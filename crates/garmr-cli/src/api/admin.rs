// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The admin / governance surface: notification silences (announced on
//! every notification channel so a stolen token can't silence QUIETLY), online case
//! pruning, the propose→approve→act decisions for rules and response-actions,
//! the action listing, and the audit-ledger verification reads
//! (`/api/audit/status` + `/api/audit/verify` — admin-gated in the HANDLER,
//! not the mount, so an unauthenticated caller can't trigger the O(ledger)
//! scan while passkey-only deployments still resolve the routes). Every
//! mutating call is gated by [`check_admin`] and audited fail-closed before
//! the change is applied.

use super::*;

/// The silence request body. Strictly typed: `hours` is REQUIRED (a missing or
/// string-typed value must not silently become a 1-hour silence — `"0"` meant
/// "clear" and would instead have CREATED one) and unknown keys are rejected
/// (a typo'd `"hosts"` must not silently widen a silence to every host).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SilenceReq {
    rule: String,
    hours: f64,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// POST /admin/silence {rule, hours, host?, reason?} — silence a rule's
/// notifications for `hours` (0 clears; max 168). The authenticated call is the
/// human approval per the propose/approve/act separation. Every change is also
/// announced on every notification channel (see [`crate::cmd::silence_notice`]).
pub(super) async fn admin_silence(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<SilenceReq>,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let reason = format!(
        "{} rule={} host={} hours={}",
        if req.hours == 0.0 { "clear" } else { "silence" },
        req.rule,
        req.host.as_deref().unwrap_or("*"),
        req.hours
    );
    st.record_admin(
        &who,
        garmr_audit::action::SILENCE,
        "rule",
        Some(&req.rule),
        Some(&reason),
    )?;
    let change = garmr_route::set_silence(
        &st.store.state,
        &req.rule,
        req.host.as_deref(),
        req.hours,
        req.reason.as_deref().unwrap_or(""),
        chrono::Utc::now(),
    )
    .map_err(bad)?;
    tracing::info!(
        rule = %req.rule,
        hours = req.hours,
        host = req.host.as_deref().unwrap_or("*"),
        "silence set by operator (API)"
    );
    // Behind the answer: a slow mail server must not hold up the operator.
    if let (Some(notifier), Some(notice)) = (
        crate::watch::notifier(),
        crate::cmd::silence_notice(&change, &who.user),
    ) {
        tokio::spawn(async move { notifier.deliver_notice(&notice).await });
    }
    Ok(Json(json!({
        "set": change.set,
        "replaced": change.replaced,
        "cleared": change.set.is_none(),
    })))
}

/// GET /admin/silences — the active silences.
pub(super) async fn admin_silences(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> ApiResult {
    check_admin(&st, &headers)?;
    let silences = st
        .store
        .state
        .active_silences(chrono::Utc::now())
        .map_err(oops)?;
    Ok(Json(json!(silences)))
}

/// Body of `POST /admin/cases/prune`. All filters optional but at least one is
/// required (never wipes the whole store). Dry-run (count only) unless `apply`.
#[derive(serde::Deserialize)]
pub(super) struct PruneReq {
    #[serde(default)]
    older_than_days: Option<i64>,
    #[serde(default)]
    opened_after: Option<String>,
    #[serde(default)]
    opened_before: Option<String>,
    #[serde(default)]
    states: Vec<String>,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    apply: bool,
}

/// POST /admin/cases/prune — case retention/cleanup over the LIVE store. The
/// daemon owns the redb writer lock, so this is the online path (the offline
/// `garmr cases prune` writes the store directly when no daemon runs). Returns
/// `{matched, deleted, applied}`; authenticated by the admin token like silence.
pub(super) async fn admin_cases_prune(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PruneReq>,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let cutoff = req
        .older_than_days
        .map(|d| chrono::Utc::now() - chrono::Duration::days(d));
    let after = req
        .opened_after
        .as_deref()
        .map(crate::parse_rfc3339)
        .transpose()
        .map_err(bad)?;
    let before = req
        .opened_before
        .as_deref()
        .map(crate::parse_rfc3339)
        .transpose()
        .map_err(bad)?;
    let want_states = req
        .states
        .iter()
        .map(|s| crate::parse_case_state(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad)?;
    let has_filter = req.older_than_days.is_some()
        || after.is_some()
        || before.is_some()
        || !want_states.is_empty()
        || req.rule.is_some()
        || req.source.is_some();
    if !has_filter {
        return Err(bad(
            "refusing to prune unfiltered — pass at least one of older_than_days / \
             opened_after / opened_before / states / rule / source",
        ));
    }
    let all = st.store.state.list_cases().map_err(oops)?;
    let matched: Vec<String> = all
        .iter()
        .filter(|c| {
            cutoff.is_none_or(|t| c.updated_at < t)
                && after.is_none_or(|t| c.opened_at >= t)
                && before.is_none_or(|t| c.opened_at <= t)
                && (want_states.is_empty() || want_states.contains(&c.state))
                && req.rule.as_ref().is_none_or(|r| &c.trigger.rule_id == r)
                && req
                    .source
                    .as_ref()
                    .is_none_or(|s| &c.trigger.event.source == s)
        })
        .map(|c| c.id.clone())
        .collect();
    let deleted = if req.apply {
        st.record_admin(
            &who,
            "cases.prune",
            "cases",
            None,
            Some(&format!("prune {} case(s)", matched.len())),
        )?;
        st.store.state.delete_cases(&matched).map_err(oops)?
    } else {
        0
    };
    tracing::info!(
        matched = matched.len(),
        deleted,
        apply = req.apply,
        "admin cases prune"
    );
    Ok(Json(json!({
        "matched": matched.len(),
        "deleted": deleted,
        "applied": req.apply,
    })))
}
/// POST /admin/rules/approve {"id"} — the human decision: transition the
/// proposal and write the rule file. Requires the admin bearer.
pub(super) async fn admin_rule_approve(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let id = body
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| bad("body must be {\"id\": \"…\"}"))?;
    let audit_id = st.record_admin(
        &who,
        garmr_audit::action::RULE_DECIDE,
        "rule_proposal",
        Some(id),
        Some("approved"),
    )?;
    let (p, path) = garmr_agent::approve_proposal(&st.store, &st.cfg, id, audit_id)
        .await
        .map_err(admin_err)?;
    tracing::info!(proposal = %p.id, path = %path.display(), "rule proposal approved by operator (API)");
    Ok(Json(json!({
        "proposal": p,
        "path": path,
        "note": "the rule takes effect at the next serve restart",
    })))
}

/// POST /admin/rules/reject {"id", "reason"?} — the human decision to reject.
pub(super) async fn admin_rule_reject(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let id = body
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| bad("body must be {\"id\": \"…\"}"))?;
    let reason = body
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .filter(|r| !r.is_empty())
        .map(String::from);
    st.record_admin(
        &who,
        garmr_audit::action::RULE_DECIDE,
        "rule_proposal",
        Some(id),
        Some(&format!("rejected: {}", reason.as_deref().unwrap_or("-"))),
    )?;
    let p = st
        .store
        .state
        .decide_proposal(
            id,
            garmr_core::ProposalStatus::Rejected,
            reason,
            chrono::Utc::now(),
        )
        .map_err(admin_err)?;
    tracing::info!(proposal = %p.id, "rule proposal rejected by operator (API)");
    Ok(Json(json!({ "proposal": p })))
}

/// GET /api/actions — all response-action proposals, newest first (with audit).
pub(super) async fn actions_list(
    State(st): State<ApiState>,
    Query(p): Query<HashMap<String, String>>,
) -> ApiResult {
    let list = st.store.state.list_actions().map_err(oops)?;
    Ok(Json(Page::from_query(&p).envelope("actions", list)))
}

/// GET /api/actions/:id — one action proposal (id prefix ok).
pub(super) async fn action_by_id(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match st.store.state.get_action(&id) {
        Ok(Some(a)) => Ok(Json(serde_json::to_value(a).map_err(oops)?)),
        Ok(None) => Err((StatusCode::NOT_FOUND, format!("no action matches {id}"))),
        Err(e) => Err(admin_err(e)),
    }
}

/// POST /admin/action/approve {"id"} — the human approval: move a Proposed
/// action to Approved. Requires the admin bearer. Does NOT execute — the
/// executor loop (or `garmr execute`) re-validates and acts separately.
pub(super) async fn admin_action_approve(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let id = body
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| bad("body must be {\"id\": \"…\"}"))?;
    st.record_admin(
        &who,
        garmr_audit::action::ACTION_DECIDE,
        "action_proposal",
        Some(id),
        Some("approved"),
    )?;
    let a = st
        .store
        .state
        .transition_action(
            id,
            &[garmr_core::ActionState::Proposed],
            garmr_core::ActionState::Approved,
            // The named principal, not the literal "human". "Who approved this
            // containment action?" is an audit question the ledger could not
            // answer while every approval was signed by the same word.
            &who.user,
            "approved via API",
            None,
            chrono::Utc::now(),
        )
        .map_err(admin_err)?;
    tracing::info!(action = %a.id, kind = a.kind.as_str(), "action approved by operator (API)");
    Ok(Json(json!({
        "action": a,
        "note": "approved — carried out by the executor loop (if enabled) or `garmr execute`",
    })))
}

/// POST /admin/action/deny {"id", "reason"?} — the human denial. Terminal.
pub(super) async fn admin_action_deny(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let id = body
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| bad("body must be {\"id\": \"…\"}"))?;
    let reason = body
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("denied via API");
    st.record_admin(
        &who,
        garmr_audit::action::ACTION_DECIDE,
        "action_proposal",
        Some(id),
        Some(&format!("denied: {reason}")),
    )?;
    let a = st
        .store
        .state
        .transition_action(
            id,
            // Deny works before OR after approval — recall an approval made in
            // error before the executor runs it.
            &[
                garmr_core::ActionState::Proposed,
                garmr_core::ActionState::Approved,
            ],
            garmr_core::ActionState::Denied,
            &who.user,
            reason,
            None,
            chrono::Utc::now(),
        )
        .map_err(admin_err)?;
    tracing::info!(action = %a.id, "action denied by operator (API)");
    Ok(Json(json!({ "action": a })))
}

/// How long a cached verdict on the ledger is served before it is checked again.
const AUDIT_HEALTH_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// A verdict on the ledger and when it was reached.
#[derive(Clone, Copy)]
struct Verdict {
    ok: bool,
    /// Unix time, for the reader.
    checked_at: i64,
    at: std::time::Instant,
}

/// The last verdict on the audit ledger, shared by every reader.
///
/// Verifying reads the whole ledger, so who may set it off matters (issue #22): a
/// poll by every open console, or a loop by one of them, must not each cost a full
/// scan. Here they cost at most one per [`AUDIT_HEALTH_TTL`] between them.
#[derive(Default)]
pub(super) struct AuditHealth {
    verdict: std::sync::Mutex<Option<Verdict>>,
    /// Held while verifying, so readers arriving together wait for one scan
    /// instead of starting one each.
    checking: tokio::sync::Mutex<()>,
}

impl AuditHealth {
    fn fresh(&self) -> Option<Verdict> {
        self.verdict
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .filter(|v| v.at.elapsed() < AUDIT_HEALTH_TTL)
    }

    fn record(&self, ok: bool) -> Verdict {
        let v = Verdict {
            ok,
            checked_at: chrono::Utc::now().timestamp(),
            at: std::time::Instant::now(),
        };
        *self.verdict.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
        v
    }

    /// The cached verdict, or the result of `check` when there is no fresh one.
    async fn get<F>(&self, check: impl FnOnce() -> F) -> Result<Verdict, (StatusCode, String)>
    where
        F: std::future::Future<Output = Result<bool, (StatusCode, String)>>,
    {
        if let Some(v) = self.fresh() {
            return Ok(v);
        }
        let _one = self.checking.lock().await;
        // Someone else may have finished the check while this one waited.
        if let Some(v) = self.fresh() {
            return Ok(v);
        }
        Ok(self.record(check().await?))
    }
}

/// Run the offline verifier over the whole ledger, off the async runtime.
async fn verify_ledger(
    ledger: &garmr_audit::AuditLedger,
) -> Result<garmr_audit::VerifyReport, (StatusCode, String)> {
    let dir = ledger.dir().to_path_buf();
    let pk = ledger.public_key();
    tokio::task::spawn_blocking(move || {
        garmr_audit::verify_dir(&dir, &garmr_audit::TrustRoot::from_public_key(pk))
    })
    .await
    .map_err(oops)?
    .map_err(oops)
}

/// GET /api/audit/status — does the audit ledger still verify?
///
/// An admin gets a verification run now, with counts and the chain head (never raw
/// record content). Everyone else who may read gets the verdict alone, from a cache:
/// `{enabled, ok, checked_at}`. Whether the ledger is intact is something every
/// analyst works on top of; answering 401 left their console saying, permanently,
/// that it could not tell. How long the ledger is and what is wrong with it stays
/// with the admins.
///
/// The route is on the read router and behind its gate (not behind `mount_admin`),
/// so every deployment resolves it instead of 404ing.
pub(super) async fn audit_status(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> ApiResult {
    let admin = check_admin(&st, &headers).is_ok();
    let Some(ledger) = st.audit.clone() else {
        return Ok(Json(json!({ "enabled": false })));
    };
    if !admin {
        let v = st
            .audit_health
            .get(|| async { Ok(verify_ledger(&ledger).await?.ok) })
            .await?;
        return Ok(Json(json!({
            "enabled": true,
            "ok": v.ok,
            "checked_at": v.checked_at,
        })));
    }
    let head = ledger.head_sequence();
    let report = verify_ledger(&ledger).await?;
    let checked_at = st.audit_health.record(report.ok).checked_at;
    Ok(Json(json!({
        "enabled": true,
        "key_id": ledger.key_id(),
        "head_sequence": head,
        "records": report.records_checked,
        "segments": report.segments,
        "checkpoints": report.checkpoints_checked,
        "last_sequence": report.last_sequence,
        "ok": report.ok,
        "checked_at": checked_at,
        "findings": report.findings.len(),
    })))
}

/// Cap the findings returned in the detail view — a badly corrupted ledger could
/// have thousands; the response stays bounded (the exact count is in
/// `/api/audit/status`), and the operator sees the first, most-actionable ones.
const MAX_VERIFY_FINDINGS: usize = 200;

/// Shape the typed verification findings into JSON (kind/sequence/detail), capped
/// at `cap`. Returns `(rows, truncated)`. Kept a pure helper so it is unit-tested
/// without standing up a ledger.
fn verify_findings_json(findings: &[garmr_audit::Finding], cap: usize) -> (Vec<Value>, bool) {
    let rows: Vec<Value> = findings
        .iter()
        .take(cap)
        .map(|f| {
            json!({
                "kind": format!("{:?}", f.kind),
                "sequence": f.sequence,
                "detail": f.detail,
            })
        })
        .collect();
    let truncated = findings.len() > rows.len();
    (rows, truncated)
}

/// GET /api/audit/verify — the FULL typed verification report: integrity, counts,
/// and the list of findings (kind / sequence / detail), capped. This is the detail
/// behind `/api/audit/status`'s findings COUNT — so an operator can see WHAT broke
/// in the tamper-evident ledger without dropping to `garmr audit verify` on the
/// host. Admin-gated IN THE HANDLER (issue #22): it runs the O(ledger) `verify_dir`
/// scan on every call, so it must be unreachable to anyone else. The route stays on the public read router (not behind `mount_admin`) so
/// token-less / passkey-only deployments still resolve it — `check_admin` is the gate.
pub(super) async fn audit_verify(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> ApiResult {
    check_admin(&st, &headers)?;
    let Some(ledger) = st.audit.clone() else {
        return Ok(Json(json!({ "enabled": false })));
    };
    let key_id = ledger.key_id();
    let head = ledger.head_sequence();
    let report = verify_ledger(&ledger).await?;
    st.audit_health.record(report.ok);

    let (findings, truncated) = verify_findings_json(&report.findings, MAX_VERIFY_FINDINGS);
    Ok(Json(json!({
        "enabled": true,
        "ok": report.ok,
        "key_id": key_id,
        "head_sequence": head,
        "records": report.records_checked,
        "segments": report.segments,
        "checkpoints": report.checkpoints_checked,
        "last_sequence": report.last_sequence,
        "findings_total": report.findings.len(),
        "findings_returned": findings.len(),
        "findings_truncated": truncated,
        "findings": findings,
    })))
}

/// POST /admin/rules/reload — hot-reload the Sigma rule set from `rules_dir`
/// without restarting `serve`.
///
/// Audited BEFORE the swap (the appaudit_reload precedent): a change to what
/// the SOC detects is a protected operational change, and the record must
/// exist even if the process dies mid-swap. A reload whose PARSE fails is a
/// 400 that leaves the previous set detecting — a SIEM whose detection plane
/// vanishes on a fat-fingered YAML file is worse than one running yesterday's
/// rules and saying so. Dedup/realert state lives in the store and is
/// untouched: a reload never re-alerts already-suppressed detections.
pub(super) async fn rules_reload(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let Some(live) = st.live_rules.clone() else {
        return Err(bad("rule reload is only available on the writer"));
    };
    st.record_admin(
        &who,
        garmr_audit::action::CONFIG_RELOAD,
        "sigma_rules",
        None,
        Some("hot-reload the rule set from rules_dir"),
    )?;
    let dir = st.cfg.detect.rules_dir.clone();
    // Parsing 50+ YAML files is blocking work; keep it off the async workers.
    let outcome = tokio::task::spawn_blocking(move || live.reload(&dir))
        .await
        .map_err(|e| oops(format!("reload task: {e}")))?;
    match outcome {
        Ok((before, after)) => Ok(Json(serde_json::json!({
            "reloaded": true,
            "rules_before": before,
            "rules_after": after,
        }))),
        Err(e) => Err(bad(format!(
            "reload failed — the PREVIOUS rule set is still active: {e}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use garmr_audit::{Finding, FindingKind};

    #[test]
    fn verify_findings_json_shapes_kind_sequence_detail_and_caps() {
        let findings = vec![
            Finding {
                kind: FindingKind::HashMismatch,
                sequence: Some(5),
                detail: "bad hash".into(),
            },
            Finding {
                kind: FindingKind::ChainBreak,
                sequence: None,
                detail: "chain broke".into(),
            },
            Finding {
                kind: FindingKind::SequenceGap,
                sequence: Some(9),
                detail: "gap".into(),
            },
        ];
        // Cap below the count → truncated, first-N kept in order.
        let (rows, truncated) = verify_findings_json(&findings, 2);
        assert_eq!(rows.len(), 2);
        assert!(truncated);
        assert_eq!(rows[0]["kind"], "HashMismatch");
        assert_eq!(rows[0]["sequence"], 5);
        assert_eq!(rows[0]["detail"], "bad hash");
        // A None sequence serializes as JSON null (not omitted).
        assert_eq!(rows[1]["kind"], "ChainBreak");
        assert_eq!(rows[1]["sequence"], Value::Null);
        // Cap above the count → all rows, not truncated.
        let (all, truncated2) = verify_findings_json(&findings, 200);
        assert_eq!(all.len(), 3);
        assert!(!truncated2);
    }

    #[test]
    fn verify_findings_json_empty_is_empty_not_truncated() {
        let (rows, truncated) = verify_findings_json(&[], MAX_VERIFY_FINDINGS);
        assert!(rows.is_empty());
        assert!(!truncated);
    }

    #[tokio::test]
    async fn many_readers_cost_one_ledger_scan_between_them() {
        // Issue #22: each of these reads used to be a full scan, which is why
        // everyone but the admin was turned away. The verdict is shared instead.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let health = std::sync::Arc::new(AuditHealth::default());
        let scans = std::sync::Arc::new(AtomicUsize::new(0));
        let readers: Vec<_> = (0..50)
            .map(|_| {
                let (health, scans) = (health.clone(), scans.clone());
                tokio::spawn(async move {
                    health
                        .get(|| async {
                            scans.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            Ok(true)
                        })
                        .await
                        .unwrap()
                        .ok
                })
            })
            .collect();
        for r in readers {
            assert!(r.await.unwrap());
        }
        assert_eq!(scans.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_check_is_not_cached_as_a_verdict() {
        // An unreadable ledger is not an intact one, nor a broken one. It must be
        // asked again, not remembered either way.
        let health = AuditHealth::default();
        assert!(health.get(|| async { Err(oops("disk")) }).await.is_err());
        assert!(!health.get(|| async { Ok(false) }).await.unwrap().ok);
    }

    /// Issue #22: `audit_verify` stays mounted on the PUBLIC read router but calls
    /// [`check_admin`] before the O(ledger) `verify_dir` scan, so nobody else can
    /// set one off at will. `check_admin`'s bearer path resolves the presented
    /// secret through the `AuthRegistry` and requires the Admin role; this
    /// exercises exactly that decision without standing up a full ledger + store.
    #[test]
    fn audit_endpoints_gate_admits_only_admin() {
        let mut reg = garmr_core::AuthRegistry::new();
        reg.add(
            "api",
            garmr_core::Role::Analyst,
            "analyst-token".to_string(),
        );
        reg.add("admin", garmr_core::Role::Admin, "admin-token".to_string());
        // The predicate check_admin applies on the bearer path: resolve → Admin.
        let admits = |secret: &str| {
            reg.resolve(secret)
                .is_some_and(|p| p.role.allows(garmr_core::Role::Admin))
        };
        // No credential at all → rejected (check_admin returns 401 UNAUTHORIZED),
        // so the scan is never reached.
        assert!(
            !admits(""),
            "a request without an admin credential must be rejected before the scan"
        );
        // An unknown / forged token → rejected.
        assert!(
            !admits("not-a-real-token"),
            "an unknown token must be rejected"
        );
        // A valid but analyst-tier token → rejected: reaching the scan needs Admin,
        // not merely a resolvable identity.
        assert!(
            !admits("analyst-token"),
            "an analyst-tier token must not reach the ledger scan"
        );
        // The admin token → admitted, so an authorized operator can still verify.
        assert!(admits("admin-token"), "the admin token must be admitted");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_reader_learns_whether_the_ledger_verifies_and_no_more() {
        // Admin-only, this left every analyst's console saying for good that it
        // could not tell whether the audit trail was intact.
        use crate::api::testkit::{Server, Setup};
        use garmr_core::Role;
        let srv = Server::start(Setup {
            tokens: vec![
                ("vera", Role::Viewer, "viewer"),
                ("admin", Role::Admin, "adm1n"),
            ],
            ..Default::default()
        })
        .await;
        let ask = |token: &'static str| {
            let srv = &srv;
            async move {
                let bearer = format!("Bearer {token}");
                srv.get("/api/audit/status", &[("authorization", &bearer)])
                    .await
            }
        };
        let fields = |r: &crate::api::testkit::Reply| {
            let v = r.json();
            let mut f: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            f.sort();
            f
        };
        let first = ask("viewer").await;
        assert_eq!(first.status, 200, "{}", first.text);
        assert_eq!(fields(&first), ["checked_at", "enabled", "ok"]);
        assert_eq!(first.json()["enabled"], true);
        assert!(first.json()["ok"].is_boolean());

        let full = ask("adm1n").await;
        assert!(fields(&full).iter().any(|f| f == "head_sequence"));
        assert_eq!(ask("nonsense").await.status, 401);
        // The full report is still the admins' own.
        let verify = srv
            .get("/api/audit/verify", &[("authorization", "Bearer viewer")])
            .await;
        assert_eq!(verify.status, 401);
    }
}
