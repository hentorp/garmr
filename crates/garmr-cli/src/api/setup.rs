// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! `GET /api/setup/status` — the first-run setup read model (Cycle 3).
//!
//! An EXPLICIT, per-step view of setup completeness computed from LIVE signals
//! (config, auth registry, passkey store, sealed secrets, ingest health) — never
//! inferred from an empty event store, so a fresh airgapped install with no events
//! is not mislabelled "misconfigured". Each of the 11 steps reports a status the
//! wizard renders: `complete` / `incomplete` / `failed` / `info` / `optional`.
//! Only `required` steps that are not `complete` hold back overall completeness.
//!
//! Admin-gated: it reports secret PRESENCE + posture (which integrations are
//! wired, admin/passkey counts) — the same admin-only dimension `/api/secrets`
//! withholds — so it must not be readable by a non-admin principal. On first run
//! the operator holds the bootstrap admin token (`GARMR_ADMIN_TOKEN`) or an admin
//! passkey, so the wizard is still reachable.

use std::path::Path;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use super::{ApiResult, ApiState};

/// One setup step as the wizard renders it.
fn step(
    id: &str,
    title: &str,
    required: bool,
    status: &str,
    detail: String,
    extra: Value,
) -> Value {
    let mut v = json!({
        "id": id,
        "title": title,
        "required": required,
        "status": status,
        "detail": detail,
    });
    if let (Value::Object(map), Value::Object(ex)) = (&mut v, extra) {
        map.extend(ex);
    }
    v
}

/// A non-intrusive writability probe: create + remove a uniquely-named dotfile in
/// `dir` (pid + a per-call counter, so concurrent status polls never share a path).
fn writable(dir: &Path) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    let probe = dir.join(format!(
        ".garmr-setup-probe-{}-{}",
        std::process::id(),
        CTR.fetch_add(1, Ordering::Relaxed)
    ));
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Count the files under `dir` and its folders (0 if the dir is absent).
fn count_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => count_files(&e.path()),
            Ok(t) => usize::from(t.is_file() || e.path().is_file()),
            Err(_) => 0,
        })
        .sum()
}

fn backend_str(b: garmr_core::LlmBackend) -> &'static str {
    match b {
        garmr_core::LlmBackend::Anthropic => "Anthropic",
        garmr_core::LlmBackend::OpenAiCompat => "An OpenAI-compatible service",
    }
}

/// Distinct event sources seen in the last 24h — captures EVERY ingest path
/// (native/seq, Flight, Loki-compat), unlike the seq-tracked collector table. A
/// bounded count; `0` on any query error (data-sources is never a hard failure).
async fn active_source_count(st: &ApiState) -> usize {
    use skade::arrow_array::{Array, Int64Array};
    let sql = "SELECT count(distinct source) AS n FROM events \
               WHERE event_ts >= now() - INTERVAL '24 hours'"
        .to_string();
    let Ok(batches) = st.store.events.sql(sql).await else {
        return 0;
    };
    for b in &batches {
        if let Some(col) = b.column(0).as_any().downcast_ref::<Int64Array>() {
            if !col.is_empty() && !col.is_null(0) {
                return col.value(0).max(0) as usize;
            }
        }
    }
    0
}

pub(super) async fn setup_status(State(st): State<ApiState>, headers: HeaderMap) -> ApiResult {
    super::auth::check_admin(&st, &headers)?;
    let airgap = garmr_core::egress::global().is_airgap();
    let sealed = st
        .cfg
        .store
        .state_db
        .parent()
        .and_then(crate::secrets::SealedSecretStore::from_env);
    let secret_set = |name: &str| {
        crate::secrets::source_of(name, sealed.as_ref()) != crate::secrets::SecretSource::Unset
    };

    let backend = st.cfg.agent.backend;
    let external = match backend {
        garmr_core::LlmBackend::Anthropic => true,
        garmr_core::LlmBackend::OpenAiCompat => st
            .cfg
            .agent
            .openai_base_url
            .as_deref()
            .map(|b| !garmr_core::is_local(garmr_core::host_of(b).unwrap_or("")))
            .unwrap_or(false),
    };
    let llm_off = st.cfg.agent.daily_budget_usd <= 0.0;
    // With a catalog of models the router picks one for each case, whatever the
    // backend above is, and any of them may be outside the network.
    let sends_out = external
        || st
            .cfg
            .route
            .router
            .models
            .iter()
            .any(|m| m.enabled && !m.is_local());

    let mut steps: Vec<Value> = Vec::new();

    // 1. Deployment mode — derived, always determined (informational).
    let mode = if airgap {
        "airgapped"
    } else if llm_off {
        "no language model"
    } else if sends_out {
        "hybrid (external LLM)"
    } else {
        "local"
    };
    let security_impact = if airgap {
        "all external egress is blocked"
    } else if llm_off {
        "no log data is sent to a language model"
    } else if sends_out {
        "the triage LLM egresses off-box — classify data sent to it accordingly"
    } else {
        "no external egress from the LLM plane"
    };
    steps.push(step(
        "deployment_mode",
        "How garmr runs",
        false,
        "info",
        match (airgap, llm_off, sends_out) {
            (true, ..) => "Cut off from the internet (air gap).",
            (_, true, _) => "Without a language model. No log data is sent to one.",
            (_, _, true) => {
                "With a language model outside your network, which is sent the log data it assesses."
            }
            _ => "With a language model on your own network. No log data is sent to one outside it.",
        }
        .into(),
        json!({ "mode": mode, "airgap": airgap, "security_impact": security_impact }),
    ));

    // 2. Storage — paths present + the state dir writable.
    let wh_ok = st.cfg.store.warehouse_dir.is_dir();
    let se_ok = st.cfg.store.search_dir.is_dir();
    let state_ok = st
        .cfg
        .store
        .state_db
        .parent()
        .map(|d| d.is_dir() && writable(d))
        .unwrap_or(false);
    let storage_ok = wh_ok && se_ok && state_ok;
    steps.push(step(
        "storage",
        "Storage",
        true,
        if storage_ok { "complete" } else { "failed" },
        if storage_ok {
            "garmr can write to its disks.".into()
        } else {
            let mut miss = Vec::new();
            if !wh_ok {
                miss.push("the event store");
            }
            if !state_ok {
                miss.push("the state database (or it cannot be written to)");
            }
            if !se_ok {
                miss.push("the search index");
            }
            format!(
                "Missing: {}. Look at the paths under [store] in the configuration.",
                miss.join(", ")
            )
        },
        json!({}),
    ));

    // 3. Admin bootstrap — an Admin env token, an Admin passkey, or an identity
    // provider group that maps to Admin.
    let admin_pk = super::passkey::admin_passkey_count(&st.store.state);
    let sso_admin = st.oidc.as_ref().is_some_and(|o| {
        o.cfg
            .policy
            .role_map
            .values()
            .any(|r| r.allows(garmr_core::Role::Admin))
    });
    let admin_present = st.auth.has_role(garmr_core::Role::Admin) || admin_pk >= 1 || sso_admin;
    steps.push(step(
        "admin",
        "An administrator",
        true,
        if admin_present {
            "complete"
        } else {
            "incomplete"
        },
        if admin_present {
            "Somebody can log in as administrator.".into()
        } else {
            "Nobody can log in as administrator. Set GARMR_ADMIN_TOKEN on the server, or register a passkey.".into()
        },
        json!({}),
    ));

    // 4. Passkey registration — ideally >= 2 admin passkeys (so one loss isn't a lockout).
    let webauthn_on = st.webauthn.is_some();
    let (pk_status, pk_detail) = if !webauthn_on {
        (
            "incomplete",
            "Passkeys are off. Set GARMR_WEBAUTHN_RP_ID on the server to log in with them."
                .to_string(),
        )
    } else if admin_pk >= 2 {
        (
            "complete",
            format!("{admin_pk} administrator passkeys are registered."),
        )
    } else if admin_pk == 1 {
        (
            "incomplete",
            "There is one administrator passkey. Register a second, so that a lost key does not lock you out.".to_string(),
        )
    } else {
        (
            "incomplete",
            "No administrator passkey is registered yet.".to_string(),
        )
    };
    steps.push(step(
        "passkeys",
        "Two passkeys",
        true,
        pk_status,
        pk_detail,
        json!({ "admin_passkeys": admin_pk }),
    ));

    // 5. Recovery — CLI-only local break-glass. It needs no per-install setup
    // (it's a property of having host access + the binary), so it is inherently
    // available; nudge the operator to verify it once.
    steps.push(step(
        "recovery",
        "A way back in",
        true,
        "complete",
        "If nobody can log in, stop garmr and run garmr recover issue-admin on the server. Try it once before you need it.".into(),
        json!({ "kind": "cli-local" }),
    ));

    // 6. LLM configuration — the backend's key is present (local backends may need none).
    let key_secret = match backend {
        garmr_core::LlmBackend::Anthropic => "ANTHROPIC_API_KEY",
        garmr_core::LlmBackend::OpenAiCompat => "GARMR_OPENAI_API_KEY",
    };
    let key_present = secret_set(key_secret);
    let llm_ok = key_present || !external;
    // A chosen way to run, not something left to do.
    steps.push(step(
        "llm",
        "Language model",
        false,
        match (llm_off, llm_ok) {
            (true, _) => "info",
            (_, true) => "complete",
            (_, false) => "incomplete",
        },
        if llm_off {
            "None is in use, because its daily budget is 0. Every investigation goes to a person."
                .to_string()
        } else if llm_ok {
            format!(
                "{} is set up{}.",
                backend_str(backend),
                if key_present {
                    ", with a key"
                } else {
                    " on your own network, and needs no key"
                }
            )
        } else {
            format!(
                "{} needs a key, and {key_secret} is not set.",
                backend_str(backend)
            )
        },
        json!({}),
    ));

    // 7. LLM reachability — airgap-aware egress-permits proxy (not a live model call).
    let (reach_status, reach_detail) = if llm_off {
        ("info", "No language model is in use.".to_string())
    } else if !external {
        ("complete", "The model is on your own network.".to_string())
    } else if airgap {
        (
            "failed",
            "garmr is cut off from the internet, and the model is on it. Choose one on your own network.".to_string(),
        )
    } else if !key_present {
        (
            "incomplete",
            "The model cannot be reached without its key.".to_string(),
        )
    } else {
        ("info", "Test it under System › Language model.".to_string())
    };
    steps.push(step(
        "llm_reachable",
        "Contact with the model",
        false,
        reach_status,
        reach_detail,
        json!({}),
    ));

    // 8. Data sources — distinct sources seen recently (any ingest path). Empty is
    // INFO, never a failure (a fresh install legitimately has no data yet — the
    // explicit-state invariant: don't infer "misconfigured" from an empty store).
    let sources = active_source_count(&st).await;
    let seq_collectors = st
        .store
        .state
        .ingest_seq_health()
        .map(|h| h.len())
        .unwrap_or(0);
    steps.push(step(
        "data_sources",
        "Events",
        false,
        if sources > 0 { "complete" } else { "info" },
        if sources > 0 {
            format!(
                "{sources} {} sent events in the last 24 hours.",
                if sources == 1 {
                    "source has"
                } else {
                    "sources have"
                }
            )
        } else {
            "None in the last 24 hours. Data Sources shows how to send some.".into()
        },
        json!({ "sources_24h": sources, "seq_collectors": seq_collectors }),
    ));

    // 9. Detection & audit — the ledger on + at least one rule/correlation.
    let audit_on = st.audit.is_some();
    let app_audit_on = st.app_audit.is_some();
    let rules_n = count_files(&st.cfg.detect.rules_dir);
    let corr_n = count_files(&st.cfg.detect.correlations_dir);
    let det_ok = audit_on && (rules_n + corr_n) > 0;
    steps.push(step(
        "detection",
        "Detection and audit ledger",
        true,
        if det_ok { "complete" } else { "incomplete" },
        format!(
            "{} files with rules. The audit ledger is {}. Following what users do in applications is {}.",
            rules_n + corr_n,
            if audit_on { "on" } else { "off" },
            if app_audit_on { "on" } else { "off" }
        ),
        json!({}),
    ));

    // 10. Notifications — not required, but never passed over in silence either: a
    // monitoring system that can tell nobody is only as good as who is looking.
    let channels = crate::watch::notifier()
        .map(|n| n.channels())
        .unwrap_or_default();
    steps.push(step(
        "notifications",
        "Alerts",
        false,
        if channels.is_empty() {
            "incomplete"
        } else {
            "complete"
        },
        if channels.is_empty() {
            "Nobody is told when something happens, other than those looking at the console.".into()
        } else {
            format!(
                "Alerts go by {}. Send a test message under Health & alerts.",
                channels.join(", ")
            )
        },
        json!({}),
    ));

    // 11. Backups — the same: not required, and not passed over.
    let backup = &st.cfg.backup;
    steps.push(step(
        "backup",
        "Backups",
        false,
        if backup.interval_secs == 0 {
            "incomplete"
        } else {
            "complete"
        },
        if backup.interval_secs == 0 {
            "None are taken. If the disk fails, everything is lost.".into()
        } else {
            format!(
                "Taken every {} hours to {}. That should not be the disk garmr itself uses.",
                backup.interval_secs.div_ceil(3600),
                backup.dir.display()
            )
        },
        json!({}),
    ));

    // 12. End-to-end self-test — CLI-only (offline, opens the store writable), so
    // it cannot run inside the read-only daemon; surface it honestly.
    steps.push(step(
        "selftest",
        "Self-test",
        false,
        "info",
        "Stop garmr and run garmr selftest on the server to try everything from end to end.".into(),
        json!({}),
    ));

    let required_incomplete: Vec<String> = steps
        .iter()
        .filter(|s| s["required"] == json!(true) && s["status"] != json!("complete"))
        .filter_map(|s| s["id"].as_str().map(str::to_string))
        .collect();
    let complete = required_incomplete.is_empty();

    Ok(Json(json!({
        "steps": steps,
        "complete": complete,
        "required_incomplete": required_incomplete,
        "mode": mode,
        "airgap": airgap,
    })))
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{Server, Setup};
    use garmr_core::{LlmBackend, ModelEntry, Role};

    /// What the setup page says about where log data goes, with a local backend and
    /// this catalog of models.
    async fn how_it_runs(configure: fn(&mut garmr_core::Config)) -> String {
        let srv = Server::start(Setup {
            tokens: vec![("ada", Role::Admin, "adm")],
            configure: Some(configure),
            ..Default::default()
        })
        .await;
        let r = srv
            .get("/api/setup/status", &[("authorization", "Bearer adm")])
            .await;
        assert_eq!(r.status, 200, "{}", r.text);
        let steps = r.json()["steps"].as_array().unwrap().clone();
        let step = steps.iter().find(|s| s["id"] == "deployment_mode").unwrap();
        step["detail"].as_str().unwrap().to_string()
    }

    fn local(cfg: &mut garmr_core::Config) {
        cfg.agent.backend = LlmBackend::OpenAiCompat;
        cfg.agent.openai_base_url = Some("http://127.0.0.1:11434/v1".into());
        cfg.agent.daily_budget_usd = 5.0;
    }

    /// The router can send a case to a model outside the network while the backend
    /// itself is local. The page must not promise that nothing leaves.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_outside_model_in_the_catalog_is_not_passed_over() {
        let said = how_it_runs(local).await;
        assert!(said.contains("your own network"), "{said}");

        let said = how_it_runs(|cfg| {
            local(cfg);
            cfg.route.router.models = vec![ModelEntry {
                name: "big".into(),
                backend: LlmBackend::Anthropic,
                model: "m".into(),
                enabled: true,
                ..Default::default()
            }];
        })
        .await;
        assert!(said.contains("outside your network"), "{said}");
    }
}
