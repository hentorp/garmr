// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Operational commands: notification `silence` management (direct or via the
//! daemon API), `compact` (offline events-table compaction — run with `serve`
//! stopped), `selftest` (an end-to-end pipeline smoke test), and `recover`
//! (break-glass emergency-admin issuance — local-only, serve stopped, audited
//! fail-closed before the credential is persisted).

use super::*;

/// `garmr notify-test` — find out that the mail server refuses garmr today, and
/// not on the night it matters.
pub(crate) async fn notify_test(cli: &Cli) -> Result<()> {
    let cfg = load_config(cli)?;
    let notifier = crate::serve::build_notifier(&cfg);
    anyhow::ensure!(
        !notifier.is_empty(),
        "no notification channel is configured — set GARMR_SMTP_HOST, GARMR_SMTP_FROM and \
         GARMR_SMTP_TO for email, GARMR_WEBHOOK_URL for a webhook, or [matrix]"
    );
    let who = std::env::var("USER").unwrap_or_else(|_| "the command line".into());
    let answers = notifier
        .deliver_notice(&crate::api::test_notice(&who))
        .await;
    let mut failed = 0;
    for (channel, answer) in &answers {
        match answer {
            Ok(()) => println!("{channel}: delivered"),
            Err(e) => {
                failed += 1;
                println!("{channel}: FAILED — {e}");
            }
        }
    }
    anyhow::ensure!(failed == 0, "{failed} of {} channels failed", answers.len());
    Ok(())
}

pub(crate) async fn silence(cli: &Cli, what: &SilenceCmd) -> Result<()> {
    let cfg = load_config(cli)?;
    let token = std::env::var("GARMR_ADMIN_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    if let (Some(token), Some(bind)) = (&token, &cfg.ingest.api_bind) {
        match silence_via_api(&cfg, bind, token, what).await {
            Ok(()) => return Ok(()),
            Err(e)
                if e.downcast_ref::<reqwest::Error>()
                    .is_some_and(nothing_listens) =>
            {
                tracing::debug!(error = %e, "daemon API not reachable; using the store directly");
            }
            Err(e) => return Err(e),
        }
    }
    let state = garmr_store::StateStore::open(&cfg.store.state_db).with_context(|| {
        format!(
            "opening state store {} — if `garmr serve` is running, set GARMR_ADMIN_TOKEN and \
             use the daemon API instead",
            cfg.store.state_db.display()
        )
    })?;
    match what {
        SilenceCmd::Set {
            rule,
            hours,
            host,
            reason,
        } => {
            // A silence suppresses alerting — a protected admin mutation. Refuse
            // on a restored-but-unpromoted follower, and audit fail-closed BEFORE
            // the write (running the CLI locally IS the human approval), matching
            // the daemon /admin path and the peer local-CLI fallbacks.
            refuse_if_restored(&cfg)?;
            crate::audit::record_admin_local(
                &cfg.audit,
                garmr_audit::action::SILENCE,
                "rule",
                Some(rule),
                Some(&format!(
                    "{} rule={rule} host={} hours={hours} (local CLI)",
                    if *hours == 0.0 { "clear" } else { "silence" },
                    host.as_deref().unwrap_or("*"),
                )),
            )?;
            let change =
                garmr_route::set_silence(&state, rule, host.as_deref(), *hours, reason, Utc::now())
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            print_silence_change(rule, &change);
            if let Some(notice) = silence_notice(&change, "the command line on the host") {
                crate::serve::build_notifier(&cfg)
                    .deliver_notice(&notice)
                    .await;
            }
        }
        SilenceCmd::List => print_silences(&state.active_silences(Utc::now())?),
    }
    Ok(())
}

/// What every channel is told about a silence, so that quieting a rule is never
/// invisible where it is felt: a stolen admin token can still quiet one, but not
/// unnoticed. It is not tied to a rule, so no silence can hold it back. `None`
/// when nothing changed.
pub(crate) fn silence_notice(
    change: &garmr_route::SilenceChange,
    by: &str,
) -> Option<garmr_agent::Notice> {
    let scope = |s: &garmr_core::Silence| match s.host.as_deref() {
        Some(host) => format!("on {host}"),
        None => "on every host".to_string(),
    };
    let (subject, body) = match (&change.set, &change.replaced) {
        (Some(s), replaced) => {
            let mut body = format!(
                "{by} silenced the rule {} {} until {}. Cases are still opened, but nobody is told.",
                s.rule,
                scope(s),
                s.until.format("%Y-%m-%d %H:%M UTC"),
            );
            if !s.reason.is_empty() {
                body += &format!("\nReason: {}", s.reason);
            }
            if let Some(r) = replaced.as_ref().filter(|r| r.host != s.host) {
                body += &format!("\nIt replaces the silence {}.", scope(r));
            }
            (format!("garmr: {} is silenced", s.rule), body)
        }
        (None, Some(r)) => (
            format!("garmr: {} is no longer silenced", r.rule),
            format!(
                "{by} lifted the silence of the rule {} {}.",
                r.rule,
                scope(r)
            ),
        ),
        (None, None) => return None,
    };
    Some(garmr_agent::Notice {
        subject,
        body,
        page: false,
    })
}

pub(crate) async fn silence_via_api(
    cfg: &garmr_core::Config,
    bind: &str,
    token: &str,
    what: &SilenceCmd,
) -> Result<()> {
    // Bounded client: a wedged daemon must fail the command, not hang it.
    let (client, base) = daemon_client(cfg, bind, std::time::Duration::from_secs(10))?;
    let refused = |status: reqwest::StatusCode, body: String| -> anyhow::Error {
        if status == reqwest::StatusCode::NOT_FOUND {
            anyhow::anyhow!(
                "daemon is running but its admin surface is disabled — restart `garmr serve` \
                 with GARMR_ADMIN_TOKEN set (or stop it and re-run this command)"
            )
        } else {
            anyhow::anyhow!("daemon refused: {status} {body}")
        }
    };
    match what {
        SilenceCmd::Set {
            rule,
            hours,
            host,
            reason,
        } => {
            let resp = client
                .post(format!("{base}/admin/silence"))
                .bearer_auth(token)
                .json(&serde_json::json!({
                    "rule": rule, "hours": hours, "host": host, "reason": reason,
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                let status = resp.status();
                return Err(refused(status, resp.text().await.unwrap_or_default()));
            }
            let v: serde_json::Value = resp.json().await?;
            let change = garmr_route::SilenceChange {
                set: v
                    .get("set")
                    .and_then(|x| serde_json::from_value(x.clone()).ok()),
                replaced: v
                    .get("replaced")
                    .and_then(|x| serde_json::from_value(x.clone()).ok()),
            };
            print_silence_change(rule, &change);
            println!("(via daemon-API)");
        }
        SilenceCmd::List => {
            let resp = client
                .get(format!("{base}/admin/silences"))
                .bearer_auth(token)
                .send()
                .await?;
            if !resp.status().is_success() {
                let status = resp.status();
                return Err(refused(status, resp.text().await.unwrap_or_default()));
            }
            let silences: Vec<garmr_core::Silence> = resp.json().await?;
            print_silences(&silences);
        }
    }
    Ok(())
}

fn print_silence_change(rule: &str, change: &garmr_route::SilenceChange) {
    match &change.set {
        Some(s) => println!(
            "silenced: {}{} until {}{}",
            s.rule,
            s.host
                .as_deref()
                .map(|h| format!(" (host {h})"))
                .unwrap_or_default(),
            s.until.format("%Y-%m-%d %H:%M UTC"),
            if s.reason.is_empty() {
                String::new()
            } else {
                format!(" — {}", s.reason)
            },
        ),
        None => match &change.replaced {
            Some(_) => println!("silence cleared for {rule}"),
            None => println!("no silence existed for {rule}"),
        },
    }
    // One silence per rule: surface a scope change so a host-scoped set that
    // destroyed a fleet-wide silence (or vice versa) is never silent.
    if let (Some(s), Some(r)) = (&change.set, &change.replaced) {
        if r.host != s.host {
            println!(
                "  NOTE: replaced earlier silence with scope {} ({} hits)",
                r.host.as_deref().unwrap_or("all hosts"),
                r.hits,
            );
        }
    }
}

fn print_silences(silences: &[garmr_core::Silence]) {
    if silences.is_empty() {
        println!("(no active silences)");
    }
    for s in silences {
        println!(
            "{:<28} host={:<12} until {}  hits={}  {}",
            s.rule,
            s.host.as_deref().unwrap_or("*"),
            s.until.format("%Y-%m-%d %H:%M UTC"),
            s.hits,
            s.reason,
        );
    }
}

/// `garmr compact` — offline events-table compaction (see `Cmd::Compact`).
/// Collapses a bloated snapshot log to one snapshot; run with `serve` stopped.
pub(crate) async fn compact_cmd(cli: &Cli) -> Result<()> {
    let cfg = load_config(cli)?;
    println!("compacting events table (offline — rewriting into a single snapshot)…");
    let report = garmr_store::events::compact_now(&cfg)
        .await
        .context("compacting events (is `garmr serve` still running? stop it first)")?;
    println!(
        "done: {} snapshots \u{2192} 1, {} rows kept",
        report.snapshots_before, report.rows
    );
    Ok(())
}

pub(crate) async fn selftest(cli: &Cli) -> Result<()> {
    let cfg = load_config(cli)?;
    println!(
        "garmr selftest — backend: {:?}, model: {}",
        cfg.agent.backend, cfg.agent.model
    );

    // 1. Matrix reachability (if configured).
    if let Some(mc) = &cfg.matrix {
        match Matrix::from_env(mc) {
            Some(m) => match m.whoami().await {
                Ok(who) => println!("  matrix whoami: {who}"),
                Err(e) => println!("  matrix whoami FAILED: {e}"),
            },
            None => println!("  matrix: GARMR_MATRIX_TOKEN not set (skipping)"),
        }
    }

    // 2. Drive a canned brute-force case through detect + agent.
    let store = Store::open(&cfg).await.context("opening store")?;
    let (detector, agent, _provider) = build_agent_from(&store, &cfg, true).await?;
    let ev = canned_event();
    store.events.append(vec![ev.clone()]).await?;
    let dets = detector.detector().evaluate(&ev);
    println!("  detection: {} rule(s) fired", dets.len());
    let Some(det) = dets.into_iter().next() else {
        println!("  no rule fired — check rules_dir; selftest cannot exercise the agent");
        return Ok(());
    };
    let mut case = Case::open(det);
    store.state.put_case(&case)?;
    match agent.triage(&mut case).await {
        Ok(()) => {
            println!("  triage state: {:?}", case.state);
            if let Some(v) = &case.verdict {
                println!(
                    "  verdict: {:?} sev{} — {}",
                    v.disposition, v.severity, v.rationale
                );
            }
        }
        Err(e) => println!("  triage FAILED: {e}"),
    }
    Ok(())
}

fn canned_event() -> Event {
    use std::collections::BTreeMap;
    let mut fields = BTreeMap::new();
    fields.insert("src_ip".into(), "203.0.113.7".into());
    fields.insert("user".into(), "root".into());
    fields.insert("port".into(), "51234".into());
    Event {
        ts: Utc::now(),
        host: "pve".into(),
        service: "sshd".into(),
        source: "journald".into(),
        environment: "prod".into(),
        severity: "warning".into(),
        log_type: "system".into(),
        message: "Failed password for root from 203.0.113.7 port 51234 ssh2".into(),
        fields,
    }
}

/// Break-glass recovery (`garmr recover`). Local-only, offline (serve stopped).
pub(crate) async fn recover(cli: &Cli, what: &RecoverCmd) -> Result<()> {
    match what {
        RecoverCmd::IssueAdmin { label, hours } => recover_issue_admin(cli, label, *hours).await,
    }
}

/// Mint a short-lived emergency Admin credential from the host and print its
/// token ONCE. Requires local host access (the root of trust) and `serve`
/// stopped (single-writer store). The issuance is recorded to the tamper-evident
/// audit ledger BEFORE the credential is persisted (fail-closed — never a bypass).
async fn recover_issue_admin(cli: &Cli, label: &str, hours: i64) -> Result<()> {
    let cfg = load_config(cli)?;
    // A node restored from a backup but not yet promoted is write-fenced: minting a
    // credential here would violate that fence and could silently vanish on the next
    // writer re-sync (false break-glass). Refuse, like the sibling `silence` path.
    refuse_if_restored(&cfg)?;
    let hours = hours.clamp(1, 168);
    let store = garmr_store::Store::open(&cfg).await.with_context(|| {
        "opening the store for recovery — stop `garmr serve` first (it holds the \
         single-writer state DB)"
    })?;
    let creds = crate::api::credentials::CredentialStore::new(&store)?;
    let ledger = crate::audit::open_ledger(&cfg.audit)?;
    let expires_at = Some(Utc::now().timestamp() + hours * 3600);

    let (token, _meta) = creds
        .issue_credential(
            label,
            "recovery",
            garmr_core::Role::Admin,
            vec!["system:admin".to_string()],
            expires_at,
            "cli-recovery",
            // A break-glass recovery credential is deliberately unrestricted:
            // it exists for the case where nothing else works, and a data scope
            // on it would be one more thing that can be wrong at exactly the
            // wrong moment.
            None,
            |id, fp| {
                // Fail-closed: with auditing ON the record MUST land before the
                // credential is saved. With auditing OFF there is nothing to
                // bypass — proceed, but say so loudly.
                let Some(ledger) = &ledger else {
                    eprintln!(
                        "WARNING: the audit ledger is disabled — this recovery will NOT be recorded"
                    );
                    return Ok(());
                };
                let rec =
                    garmr_audit::AuditRecord::new(garmr_audit::action::RECOVERY_ADMIN, "recovery")
                        .actor(
                            garmr_audit::ActorType::Human,
                            "cli-recovery".to_string(),
                            Some("Admin"),
                        )
                        .auth_method("cli-local")
                        .outcome(garmr_audit::Outcome::Success)
                        .policy(garmr_audit::PolicyDecision::Allowed)
                        .object_id(id)
                        .reason(format!(
                            "emergency admin credential '{label}' ({fp}) expiring in {hours}h"
                        ));
                ledger
                    .append(rec)
                    .map(|_| ())
                    .map_err(|e| format!("audit append failed (refusing to mint un-audited): {e}"))
            },
        )
        .map_err(|e| anyhow::anyhow!("issuing the recovery credential: {e}"))?;

    println!(
        "Emergency Admin credential '{label}' issued (expires in {hours}h), recorded to the audit ledger.\n"
    );
    println!("    {token}\n");
    println!(
        "Start `garmr serve`, then use this token as a Bearer to log in, register a fresh\n\
         admin passkey, and REVOKE this credential in System → Access. It is shown only here."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silence_is_told_with_who_what_and_for_how_long() {
        let now = Utc::now();
        let silence = |host: Option<&str>| garmr_core::Silence {
            rule: "ssh-bruteforce".into(),
            host: host.map(String::from),
            until: now + chrono::Duration::hours(4),
            reason: "patch night".into(),
            created: now,
            hits: 0,
        };
        let change = |set, replaced| garmr_route::SilenceChange { set, replaced };
        let n = silence_notice(
            &change(Some(silence(None)), Some(silence(Some("web-1")))),
            "anna",
        )
        .unwrap();
        assert!(!n.page, "nobody is woken for it");
        for said in [
            "anna",
            "ssh-bruteforce",
            "on every host",
            "UTC",
            "patch night",
            "on web-1",
        ] {
            assert!(n.body.contains(said), "{said}: {}", n.body);
        }
        let n = silence_notice(&change(None, Some(silence(None))), "anna").unwrap();
        assert!(n.subject.contains("no longer silenced"));
        assert!(silence_notice(&change(None, None), "anna").is_none());
    }
}
