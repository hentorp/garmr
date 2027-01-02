// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Policies — access policies, their scope, and their violations, kept distinct
//! from behavioral Detections. The list and detail read the promoted policy set;
//! the detail page adds the governed lifecycle: simulate (a non-mutating backtest
//! over recent audit history), draft a new version, and activate / rollback /
//! retire through audited registry promotions. Every write is an admin-gated,
//! audited registry action — never a direct edit of the enforced set.

use leptos::prelude::*;
use serde_json::{json, Value};

use crate::confirm::{ConfirmSpec, Reversibility};
use crate::route::{Area, View};
use crate::{api, event, ui, when, Store};

fn effect_class(effect: &str) -> &'static str {
    match effect {
        "deny" => "bad",
        "require_justification" => "warn",
        "allow" => "pass",
        _ => "dim",
    }
}

/// Registry lifecycle `effective_state` → reserved status class.
fn lifecycle_class(state: &str) -> &'static str {
    match state {
        "Approved" => "pass",
        "Draft" => "warn",
        // Rejected and retired ones are history, not alarms.
        _ => "dim",
    }
}

/// What a policy is limited to, in words: one entry for each part that is filled in,
/// and none at all when it applies to everything. Every part must show, because a
/// policy for one role that reads as a policy for everybody is worse than no page.
fn limits(v: &Value) -> Vec<String> {
    let Some(parts) = v.as_object() else {
        return Vec::new();
    };
    parts
        .iter()
        .filter_map(|(key, value)| {
            let said = match value {
                Value::Array(a) if key == "weekdays" => a
                    .iter()
                    .filter_map(Value::as_u64)
                    .filter_map(|d| WEEKDAYS.get(d as usize).copied())
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::Array(a) => a
                    .iter()
                    .map(|x| x.as_str().map_or_else(|| x.to_string(), String::from))
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::Bool(b) if key == "service_account" => {
                    return Some(
                        if *b {
                            "service accounts only"
                        } else {
                            "people only"
                        }
                        .into(),
                    );
                }
                Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
                Value::Number(n) => n.to_string(),
                Value::Object(h) if key == "hours" => format!(
                    "{} {:02}:00 to {:02}:00",
                    if h.get("outside").and_then(Value::as_bool) == Some(true) {
                        "outside"
                    } else {
                        "from"
                    },
                    h.get("start").and_then(Value::as_u64).unwrap_or(0),
                    h.get("end").and_then(Value::as_u64).unwrap_or(0),
                ),
                Value::Object(_) => value.to_string(),
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
            };
            (!said.is_empty()).then(|| {
                // A table's name says itself what it is.
                if key == "objects" {
                    said
                } else {
                    format!("{} {said}", key.replace('_', " "))
                }
            })
        })
        .collect()
}

const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// The limits as a sentence, or the word for having none.
fn limited_to(p: &Value, part: &str, none: &str) -> String {
    let said = p.get(part).map(limits).unwrap_or_default();
    if said.is_empty() {
        none.into()
    } else {
        api::clean(&said.join("; "))
    }
}

/// Can an investigation of this rule be about a policy with this effect? The rule
/// says what was broken, not which policy, so the effect is as close as it gets.
fn may_be_about(rule: &str, effect: &str, policy: &str) -> bool {
    let kind = match effect {
        "deny" => "app-forbidden-access",
        "require_justification" => "app-missing-justification",
        "require_approval" => "app-missing-approval",
        _ => "",
    };
    (!kind.is_empty() && rule == kind) || rule.to_lowercase().contains(&policy.to_lowercase())
}

pub fn list_view(store: Store) -> impl IntoView {
    let f = super::Fetch::new();
    f.load("/api/policies".into());
    view! {
        <div class="page">
            {ui::page_header("Policies", Area::Policies.blurb())}
            {move || {
                if let Some(e) = f.err.get() { return super::error_state(e); }
                let rows = f.rows("policies");
                if rows.is_empty() {
                    if f.loading.get() { return ui::loading("loading policies…"); }
                    return ui::empty("No policies yet. They are written as files and show up here once they are approved.");
                }
                view! {
                    <div class="row resultmeta">
                        <span class="dimtext">{ui::count(rows.len() as i64, "policy", "policies")}</span>
                        {ui::help_tip("When several policies match the same access, one that forbids it wins over one that asks for a reason, which wins over one that allows it. Between two of the same kind, the higher priority wins.")}
                    </div>
                    {super::table(&["policy", "effect", "applies to", "for", "in force", "priority"],
                        rows.into_iter().map(|p| {
                            let id = api::s(&p, "id");
                            let idc = id.clone();
                            let effect = api::s(&p, "effect");
                            let enabled = p.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                            let title_text = api::clean(&api::s(&p, "title"));
                            let link_id = id.clone();
                            view! {
                                <tr class="rowlink" on:click=move |_| store.nav.go(View::Policy(idc.clone()))>
                                    <td>
                                        <div>
                                            <ui::ViewLink view=View::Policy(link_id) class="rowtarget">
                                                {title_text}
                                            </ui::ViewLink>
                                        </div>
                                        <div class="mono dimtext">{id}</div>
                                    </td>
                                    <td>{ui::pill(effect_class(&effect), effect.replace('_', " "))}</td>
                                    <td>{limited_to(&p, "resource", "everything")}</td>
                                    <td>{limited_to(&p, "subject", "everybody")}</td>
                                    <td>{if enabled { ui::pill("pass", "yes") } else { ui::pill("dim", "no") }}</td>
                                    <td class="num">{api::num(&p, "priority").to_string()}</td>
                                </tr>
                            }
                        }).collect_view().into_any())}
                }.into_any()
            }}
        </div>
    }
}

pub fn detail_view(store: Store, id: String) -> impl IntoView {
    let f = super::Fetch::new();
    f.load(format!("/api/policies/{}", api::enc(&id)));
    let cases = super::Fetch::new();
    cases.load("/api/cases".into());
    let id2 = id.clone();
    view! {
        <div class="page">
            {move || {
                if let Some(e) = f.err.get() { return super::error_state(e); }
                match f.data.get().as_ref().and_then(|v| v.get("policy").cloned()) {
                    None => ui::loading("loading policy…"),
                    Some(p) => policy_detail(store, &p, cases, &id2),
                }
            }}
        </div>
    }
}

fn policy_detail(store: Store, p: &Value, cases: super::Fetch, id: &str) -> AnyView {
    let effect = api::s(p, "effect");
    let id_owned = id.to_string();
    view! {
        {ui::page_header(api::s(p, "title"), api::s(p, "description"))}
        <div class="card">
            <div class="row"><span class="dimtext">"Effect"</span>{ui::pill(effect_class(&effect), effect.replace('_', " "))}
                <span class="dimtext">"Priority"</span><span class="mono">{api::num(p, "priority").to_string()}</span>
                <span class="dimtext">"Version"</span><span class="mono">{api::num(p, "version").to_string()}</span></div>
            {ui::kv_list(vec![
                ("Policy id", api::s(p, "id")),
                ("Applies to", limited_to(p, "resource", "everything")),
                ("For", limited_to(p, "subject", "everybody")),
                ("When", limited_to(p, "condition", "always")),
                ("Created by", api::s(p, "created_by")),
                ("Approved by", api::s(p, "approved_by")),
            ])}
        </div>

        // Backtest: replay this policy over recent audit history (non-mutating).
        {simulate_section(p)}

        // Governed lifecycle: versions, activate/rollback/retire, draft a new version.
        {lifecycle_panel(p, id)}

        // Cross-linked violations: cases whose rule references this policy family.
        <section class="sect">
            <h2>"Investigations that may be about it"{ui::help_tip("An investigation of forbidden access does not say which policy forbade it, so those that are about another policy with the same effect are here too.")}</h2>
            {move || {
                if let Some(e) = cases.err.get() { return super::error_state(e); }
                if cases.data.get().is_none() { return ui::loading("loading…"); }
                let hits: Vec<Value> = cases.rows("cases").into_iter().filter(|c| {
                    let trig = c.get("trigger").cloned().unwrap_or(Value::Null);
                    may_be_about(&api::s(&trig, "rule_id"), &effect, &id_owned)
                }).collect();
                if hits.is_empty() { return ui::empty("None."); }
                super::table(&["what happened", "state", "updated"],
                    hits.into_iter().map(|c| {
                        let cid = api::s(&c, "id"); let cidc = cid.clone();
                        let trig = c.get("trigger").cloned().unwrap_or(Value::Null);
                        let place = trig.get("event").map(event::who_where).unwrap_or_default();
                        view! {
                            <tr class="rowlink" on:click=move |_| store.nav.go(View::Investigation(cidc.clone()))>
                                <td>
                                    <ui::ViewLink view=View::Investigation(cid) class="rowtarget">
                                        {event::rule_name(&trig)}
                                    </ui::ViewLink>
                                    <div class="dimtext">{place}</div>
                                </td>
                                <td>{ui::state_badge(&api::s(&c, "state"))}</td>
                                <td class="time">{when::when(&api::s(&c, "updated_at"))}</td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
        </section>
    }.into_any()
}

/// The governed policy lifecycle (Phase B / DoD 6): the versioned registry records
/// for this policy (draft → active → deprecated), and the admin actions — activate
/// (promote), rollback (re-promote a prior version), retire, and draft a new
/// version. All on the Phase-A registry; every action is admin-gated and audited.
fn lifecycle_panel(p: &Value, id: &str) -> AnyView {
    let idv = StoredValue::new(id.to_string());
    let reg = super::Fetch::new();
    let load_reg = move || {
        reg.load(format!(
            "/api/registry/policy/{}",
            api::enc(&idv.get_value())
        ))
    };
    load_reg();
    let out = RwSignal::new(Option::<Result<Value, api::ApiError>>::None);
    let busy = RwSignal::new(false);
    let draft_json = RwSignal::new(serde_json::to_string_pretty(p).unwrap_or_default());
    let rationale = RwSignal::new(String::new());
    // The lifecycle change a confirmation will commit: (action, version).
    let pending_life = RwSignal::new(Option::<(&'static str, String)>::None);
    let confirm_life = RwSignal::new(Option::<ConfirmSpec>::None);

    // Run an admin POST, then refresh the version list on success.
    let run = move |url: String, body: Value| {
        busy.set(true);
        out.set(None);
        leptos::task::spawn_local(async move {
            let r = api::send_post(&url, body).await;
            busy.set(false);
            let ok = r.is_ok();
            out.set(Some(r));
            if ok {
                load_reg();
            }
        });
    };
    let promote = move |version: String| {
        run(
            "/admin/registry/promote".into(),
            json!({ "kind": "policy", "name": idv.get_value(), "version": version, "reason": "activate via console" }),
        )
    };
    // Retire CLEARS the channel pointer (deactivates the whole policy) — only valid
    // on the active version. Reject marks a specific NON-active version rejected
    // WITHOUT touching the pointer, for discarding a draft.
    let retire = move |version: String| {
        run(
            "/admin/registry/retire".into(),
            json!({ "kind": "policy", "name": idv.get_value(), "version": version, "reason": "deactivate via console" }),
        )
    };
    let reject = move |version: String| {
        run(
            "/admin/registry/reject".into(),
            json!({ "kind": "policy", "name": idv.get_value(), "version": version, "reason": "discard draft via console" }),
        )
    };
    let submit_draft = move |_| match serde_json::from_str::<Value>(&draft_json.get()) {
        Err(e) => out.set(Some(Err(api::ApiError {
            status: 400,
            message: format!("invalid JSON: {e}"),
        }))),
        Ok(pol) => run(
            "/admin/policies/draft".into(),
            json!({ "policy": pol, "rationale": rationale.get() }),
        ),
    };

    view! {
        <section class="sect">
            <h2>"Versions"</h2>
            <p class="sub">"One version is in force at a time. A draft does nothing until somebody puts it in force, and an older version can be put back the same way."</p>
            {move || {
                if let Some(e) = reg.err.get() {
                    return super::error_state(e);
                }
                // Compare on the active VERSION (two records can share a digest).
                let active_ver = reg.data.get().as_ref().and_then(|v| v.get("active_version")).and_then(Value::as_str).unwrap_or("").to_string();
                let records = reg.rows("records");
                if records.is_empty() {
                    if reg.loading.get() { return ui::loading("loading versions…"); }
                    return ui::empty("No other versions. Write one below.");
                }
                super::table(&["version", "state", "in force", "by", ""],
                    records.into_iter().map(|r| {
                        let ver = api::s(&r, "version");
                        let (v1, v2, v3) = (ver.clone(), ver.clone(), ver.clone());
                        let state = api::s(&r, "effective_state");
                        let is_active = !active_ver.is_empty() && ver == active_ver;
                        view! {
                            <tr>
                                <td class="mono">{ver}</td>
                                <td>{ui::pill(lifecycle_class(&state), state)}</td>
                                <td>{if is_active { ui::pill("pass", "yes") } else { ui::pill("dim", "—") }}</td>
                                <td class="dimtext">{api::s(&r, "registered_by")}</td>
                                <td>
                                    // Activate + Reject apply to a non-active version; Retire (a
                                    // channel-wide deactivate) only to the active one.
                                    {(!is_active).then(|| view! {
                                        <button class="btn sm" prop:disabled=move || busy.get() on:click=move |_| {
                                            pending_life.set(Some(("promote", v1.clone())));
                                            confirm_life.set(Some(ConfirmSpec::new(
                                                "Put this version in force",
                                                format!("version {}", v1.clone()),
                                                "garmr starts to judge accesses by this version instead of the \
                                                 one in force now.",
                                                Reversibility::ForwardOnly(
                                                    "every version is kept, and any of them can be put in force".into()),
                                                "Put in force",
                                            )));
                                        }>"Put in force"</button>
                                        <button class="btn ghost sm" prop:disabled=move || busy.get() on:click=move |_| {
                                            pending_life.set(Some(("reject", v3.clone())));
                                            confirm_life.set(Some(ConfirmSpec::new(
                                                "Throw this draft away",
                                                format!("version {}", v3.clone()),
                                                "The draft is marked as rejected. The version in force is not \
                                                 touched.",
                                                Reversibility::Reversible(
                                                    "a new draft can be written".into()),
                                                "Throw away",
                                            )));
                                        }>"Throw away"</button>
                                    })}
                                    {is_active.then(|| view! {
                                        <button class="btn warn sm" prop:disabled=move || busy.get() on:click=move |_| {
                                            pending_life.set(Some(("retire", v2.clone())));
                                            confirm_life.set(Some(ConfirmSpec::new(
                                                "Stop using this policy",
                                                format!("version {}", v2.clone()),
                                                "No version is in force any more. garmr no longer reacts to the \
                                                 accesses this policy was about.",
                                                Reversibility::Reversible(
                                                    "put a version in force again".into()),
                                                "Stop using it",
                                            ).danger()));
                                        }>"Stop using it"</button>
                                    })}
                                </td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}

            <div class="card">
                <div class="card-head"><h3>"Write a new version"</h3></div>
                <p class="dimtext">"Edit the policy and save it as a draft. garmr checks it, and it does nothing until you put it in force."</p>
                <textarea class="mono code" aria-label="Policy JSON"
                    prop:value=move || draft_json.get() on:input=move |ev| draft_json.set(event_target_value(&ev))></textarea>
                <div class="row">
                    <input type="text" class="grow" aria-label="Why it is changed" placeholder="Why it is changed"
                        prop:value=move || rationale.get() on:input=move |ev| rationale.set(event_target_value(&ev))/>
                    <button class="btn primary sm" on:click=submit_draft prop:disabled=move || busy.get()>
                        {move || if busy.get() { "Saving…" } else { "Save as draft" }}
                    </button>
                </div>
            </div>
            {move || out.get().map(|r| match r {
                Err(e) => super::error_state(e),
                Ok(v) => {
                    let outcome = v.get("outcome").and_then(Value::as_str).map(String::from)
                        .or_else(|| v.get("promotion").map(|_| "in force".to_string()))
                        .unwrap_or_else(|| "done".to_string());
                    ui::banner("pass", format!("{}.", crate::status::humanize(&outcome)))
                }
            })}
        </section>
            <ui::ConfirmDialog spec=confirm_life on_confirm=move || {
                if let Some((action, version)) = pending_life.get() {
                    match action {
                        "promote" => promote(version),
                        "retire" => retire(version),
                        _ => reject(version),
                    }
                }
            }/>
    }
    .into_any()
}

/// Backtest a policy over recent audit history via `POST /api/policies/simulate`
/// — the real endpoint, over real data. Non-mutating: it enforces and saves
/// nothing, so it is safe to run against any (even enabled) policy.
fn simulate_section(p: &Value) -> AnyView {
    let policy = p.clone();
    let out = RwSignal::new(Option::<Result<Value, api::ApiError>>::None);
    let busy = RwSignal::new(false);
    let run = move |_| {
        let body = json!({ "policy": policy.clone(), "hours": 168 });
        busy.set(true);
        out.set(None);
        leptos::task::spawn_local(async move {
            let r = api::send_post("/api/policies/simulate", body).await;
            busy.set(false);
            out.set(Some(r));
        });
    };
    view! {
        <section class="sect">
            <h2>"Try it on the past week"</h2>
            <p class="sub">"See what this policy would have done with the accesses of the last 7 days. Nothing is saved and nobody is affected."</p>
            <button class="btn primary sm" on:click=run prop:disabled=move || busy.get()>
                {move || if busy.get() { "Trying…" } else { "Try it" }}
            </button>
            {move || out.get().map(|r| match r {
                Err(e) => super::error_state(e),
                Ok(v) => {
                    let rep = v.get("report").cloned().unwrap_or(Value::Null);
                    let scanned = api::num(&v, "scanned");
                    let audit = api::num(&v, "audit_accesses");
                    let stamped = v.get("stamped").and_then(Value::as_bool).unwrap_or(false);
                    view! {
                        <div class="card">
                            <div class="row resultmeta"><span class="dimtext">{format!("Tried on {}, out of {}.", ui::count(audit, "access", "accesses"), ui::count(scanned, "event", "events"))}</span>
                                {(!stamped).then(|| ui::pill("warn", "without the resource catalog, conditions on class are not counted"))}</div>
                            {ui::kv_list(vec![
                                ("Accesses it applies to", api::num(&rep, "matched").to_string()),
                                ("Would have forbidden", api::num(&rep, "deny").to_string()),
                                ("Would have asked for a reason", api::num(&rep, "require_justification").to_string()),
                                ("Would have asked for approval", api::num(&rep, "require_approval").to_string()),
                                ("Would have alerted on", api::num(&rep, "alert").to_string()),
                                ("Users affected", super::arr(&rep, "affected_users").len().to_string()),
                                ("Resources affected", super::arr(&rep, "affected_objects").len().to_string()),
                                ("Probably harmless", api::num(&rep, "likely_false_positives").to_string()),
                            ])}
                        </div>
                    }.into_any()
                }
            })}
        </section>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A policy for one role must never read as a policy for everybody.
    #[test]
    fn every_limit_of_a_policy_is_said() {
        let p = json!({
            "subject": { "users": [], "roles": ["clerk"], "groups": [], "service_account": false },
            "resource": { "objects": ["raw.*", "hr.pay"], "data_classifications": ["confidential"] },
            "condition": { "weekdays": [5, 6], "hours": { "start": 8, "end": 17, "outside": true }, "export": true, "min_rows_read": null },
        });
        let said = |part| limited_to(&p, part, "none");
        assert!(said("subject").contains("roles clerk"));
        assert!(said("subject").contains("people only"));
        assert!(said("resource").contains("raw.*, hr.pay"));
        assert!(said("resource").contains("data classifications confidential"));
        assert!(said("condition").contains("weekdays Saturday, Sunday"));
        assert!(said("condition").contains("outside 08:00 to 17:00"));
        assert!(said("condition").contains("export yes"));
        assert!(!said("condition").contains("min rows"));
    }

    #[test]
    fn a_policy_without_limits_is_for_everybody() {
        let p = json!({ "subject": { "users": [], "service_account": null } });
        assert_eq!(limited_to(&p, "subject", "everybody"), "everybody");
        assert_eq!(limited_to(&p, "resource", "everything"), "everything");
    }

    #[test]
    fn investigations_are_matched_on_what_the_policy_does() {
        assert!(may_be_about("app-forbidden-access", "deny", "p1"));
        assert!(!may_be_about(
            "app-forbidden-access",
            "require_approval",
            "p1"
        ));
        assert!(may_be_about(
            "app-missing-approval",
            "require_approval",
            "p1"
        ));
        assert!(!may_be_about("garmr-sudo-auth-failure", "alert", "p1"));
        assert!(may_be_about("custom-p1-rule", "alert", "P1"));
    }
}
