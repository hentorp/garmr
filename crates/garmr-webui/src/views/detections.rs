// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Detections — the detection surface, kept distinct from Policies. The tabs:
//! Findings (behavioral detector output, with the detector + baseline context),
//! Rule proposals (agent-drafted rules → human approve/reject), Baselines (the
//! grant-of-trust lifecycle), Silences (rules nobody is told about for a while),
//! Known activity (what is expected, and comes last in the queue), and Learning
//! (the champion/challenger detector-config loop — see `views::learning`). Every
//! write is authorized by the server and audited.

use leptos::prelude::*;
use serde_json::{json, Value};

use crate::confirm::{ConfirmSpec, Reversibility};
use crate::route::Area;
use crate::{api, ui, Store};

pub fn view(store: Store) -> impl IntoView {
    let tab = move || store.nav.param("tab").unwrap_or_else(|| "findings".into());
    let set_tab = move |t: &'static str| store.nav.set_query(format!("tab={t}"));

    view! {
        <div class="page">
            {ui::page_header("Detections", Area::Detections.blurb())}
            {super::tabs(&[
                ("findings", "Findings"),
                ("proposals", "Rule proposals"),
                ("baselines", "Baselines"),
                ("silences", "Silences"),
                ("known", "Known activity"),
                ("learning", "Learning"),
            ], tab(), set_tab)}
            {move || match tab().as_str() {
                "proposals" => proposals_tab(store),
                "baselines" => baselines_tab(store),
                "silences" => silences_tab(store),
                "known" => known_tab(store),
                "learning" => crate::views::learning::tab(store),
                _ => findings_tab(),
            }}
        </div>
    }
}

fn findings_tab() -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/findings".into());
    view! {
        <div>
            <p class="sub">"Behavioral-detector findings "{ui::help_tip("A finding is one behavioral anomaly a detector flagged — activity that departs from an entity's learned-normal baseline. Treat it as a lead to review, not a confirmed incident.")}" — a finding fires only against a "<b>"Trusted"</b>" baseline. An empty list usually means no baseline is mature yet (see the Baselines tab), not that nothing happened."</p>
            <p class="sub">"The "<b>"band"</b>" column is this finding's "<b>"severity"</b>" — how serious it is on its own "{ui::help_tip("Severity rates a single finding in isolation. A host's risk is different: it is the accumulated picture across many signals over time, so a high-severity finding does not always mean a high-risk host.")}". The "<b>"score"</b>" is the detector's confidence that the activity is anomalous (0 = normal, 1 = highly unusual)."</p>
            {f.framed("findings", "no detector findings", |rows| {
                super::table(&["host", "band", "level", "score", "detector"],
                    rows.into_iter().map(|r| {
                        let host = r.get("event").map(|e| api::s(e, "host")).unwrap_or_default();
                        view! {
                            <tr>
                                <td class="mono">{if host.is_empty() { "—".into() } else { host }}</td>
                                <td>{ui::sev_badge(&api::s(&r, "band"))}</td>
                                <td>{api::s(&r, "level")}</td>
                                <td class="mono dimtext">{format!("{:.2}", r.get("score").and_then(Value::as_f64).unwrap_or(0.0))}</td>
                                <td class="dimtext">{api::clean(&api::s(&r, "detector"))}</td>
                            </tr>
                        }
                    }).collect_view().into_any())
            })}
        </div>
    }.into_any()
}

fn proposals_tab(store: Store) -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/rules/proposals".into());
    let note = RwSignal::new(Option::<Result<String, api::ApiError>>::None);
    // The rule change a confirmation will commit.
    let pending_rule = RwSignal::new(Option::<(&'static str, String)>::None);
    let confirm = RwSignal::new(Option::<ConfirmSpec>::None);
    let act = move |path: &'static str, id: String| {
        note.set(None);
        leptos::task::spawn_local(async move {
            match api::send_post(path, json!({ "id": id })).await {
                Ok(_) => {
                    store.log_activity(format!("Rule {path}"), true, String::new(), None);
                    let msg = match path {
                        "/admin/rules/approve" => "Rule proposal approved",
                        "/admin/rules/reject" => "Rule proposal rejected",
                        _ => "Rule proposal updated",
                    };
                    note.set(Some(Ok(msg.into())));
                    f.load("/api/rules/proposals".into());
                }
                Err(e) => {
                    store.log_activity("Rule action failed", false, e.to_string(), None);
                    note.set(Some(Err(e)));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"Agent-drafted detection rules "{ui::help_tip("A rule proposal is a new detection rule the agent drafted from real log data. It is inert until you approve it — approving adds it to the active ruleset, rejecting discards it. The backtest column shows how many past events the draft rule would have matched.")}", grounded in real log data. Propose ≠ act — you approve a proposal into the ruleset or reject it."</p>
            {move || note.get().map(|r| match r { Ok(m) => ui::pill("pass", m), Err(e) => super::error_state(e) })}
            {f.framed("proposals", "No rule proposals yet — the agent drafts these while investigating, so run a threat hunt from Intelligence › Hunts to generate some. (The CLI can draft them too.)", move |rows| {
                super::table(&["ID", "status", "kind", "backtest", "title", ""],
                    rows.into_iter().map(|r| {
                        let id = api::s(&r, "id");
                        let st = api::s(&r, "status");
                        let hits = r.get("backtest").and_then(|b| b.get("hits")).and_then(Value::as_u64).unwrap_or(0);
                        let pending = st != "approved" && st != "rejected";
                        let (ia, ir) = (id.clone(), id.clone());
                        view! {
                            <tr>
                                <td class="mono dimtext">{api::short(&r, "id")}</td>
                                <td>{ui::pill(crate::status::proposal_class(&st), crate::status::humanize(&st))}</td>
                                <td class="mono dimtext">{api::s(&r, "kind")}</td>
                                <td class="mono dimtext">{format!("{hits} hits")}</td>
                                <td class="msg">{api::clean(&api::s(&r, "title"))}</td>
                                <td>{pending.then(move || view! {
                                    <button class="btn primary sm" on:click=move |_| {
                                        pending_rule.set(Some(("/admin/rules/approve", ia.clone())));
                                        confirm.set(Some(ConfirmSpec::new(
                                            "Approve rule proposal",
                                            ia.clone(),
                                            "The rule joins the active ruleset and starts producing \
                                             detections on live events.",
                                            Reversibility::Reversible(
                                                "the rule can be disabled again from the ruleset".into()),
                                            "Approve rule",
                                        )));
                                    }>"Approve"</button>
                                    <button class="btn ghost sm" on:click=move |_| {
                                        pending_rule.set(Some(("/admin/rules/reject", ir.clone())));
                                        confirm.set(Some(ConfirmSpec::new(
                                            "Reject rule proposal",
                                            ir.clone(),
                                            "The proposal is dismissed and will not join the ruleset. \
                                             Anything it would have detected stays undetected.",
                                            Reversibility::Reversible(
                                                "the proposal can be raised again by the learning loop".into()),
                                            "Reject proposal",
                                        )));
                                    }>"Reject"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any())
            })}
            <ui::ConfirmDialog spec=confirm on_confirm=move || {
                if let Some((path, id)) = pending_rule.get() { act(path, id); }
            }/>
        </div>
    }.into_any()
}

fn baselines_tab(store: Store) -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/appaudit/baselines".into());
    let note = RwSignal::new(Option::<Result<String, api::ApiError>>::None);
    let pending_b = RwSignal::new(Option::<(&'static str, String, String)>::None);
    let confirm_b = RwSignal::new(Option::<ConfirmSpec>::None);
    let act = move |path: &'static str, kind: String, id: String| {
        note.set(None);
        leptos::task::spawn_local(async move {
            match api::send_post(path, json!({ "kind": kind, "id": id })).await {
                Ok(_) => {
                    store.log_activity(format!("Baseline {path}"), true, id.clone(), None);
                    let msg = match path {
                        "/admin/appaudit/baselines/promote" => "Baseline promoted to Trusted",
                        "/admin/appaudit/baselines/suspect" => "Baseline marked suspicious",
                        "/admin/appaudit/baselines/clear" => "Baseline suspicion cleared",
                        _ => "Baseline updated",
                    };
                    note.set(Some(Ok(msg.into())));
                    f.load("/api/appaudit/baselines".into());
                }
                Err(e) => {
                    store.log_activity("Baseline action failed", false, e.to_string(), None);
                    note.set(Some(Err(e)));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"Behavioral baselines per entity "{ui::help_tip("A baseline is the learned-normal profile for one entity. Its maturity moves through Candidate (still learning, never queried), Trusted (mature enough to detect against), and Suspicious (tainted, so it is ignored). Only a Trusted baseline produces findings.")}". A detector only queries a "<b>"Trusted"</b>" baseline — promote to grant trust (the server re-checks the hard blocks: open investigation, prior violation, suspicious mark), suspect to taint, clear after review."</p>
            {move || note.get().map(|r| match r { Ok(m) => ui::pill("pass", m), Err(e) => super::error_state(e) })}
            {move || {
                if let Some(e) = f.err.get() {
                    if e.status == 404 { return ui::disabled_panel("Application audit", &crate::caps::FeatureState{ state:"disabled".into(), reason: Some("turn on Application audit in System › Configuration › Detection".into())}); }
                    return super::error_state(e);
                }
                let rows = f.rows("baselines");
                if rows.is_empty() { return if f.loading.get() { ui::loading("loading…") } else { ui::empty("No behavioral baselines have formed yet — they build automatically as entities accumulate observed activity, so check back once your sources have been delivering events for a while.") }; }
                super::table(&["kind", "entity", "state", "maturity", "stats", ""],
                    rows.into_iter().map(|b| {
                        let kind = api::s(&b, "kind");
                        let id = api::s(&b, "id");
                        let state = api::s(&b, "state");
                        let stats = format!("{} observations, {} days, {} sources", api::num(&b,"observations"), api::num(&b,"span_days"), api::num(&b,"distinct_sources"));
                        let can_p = state == "Candidate";
                        let can_s = state == "Candidate" || state == "Trusted";
                        let can_c = state == "Suspicious";
                        let (kp, ip) = (kind.clone(), id.clone());
                        let (ks, is_) = (kind.clone(), id.clone());
                        let (kc, ic) = (kind.clone(), id.clone());
                        view! {
                            <tr>
                                <td>{ui::pill("dim", crate::status::humanize(&kind))}</td>
                                <td class="mono">{id}</td>
                                <td>{ui::pill(crate::status::baseline_class(&state), if state.is_empty() { "—".into() } else { state })}</td>
                                <td class="dimtext">{api::s(&b, "maturity")}</td>
                                <td class="dimtext">{stats}</td>
                                <td>
                                    {can_p.then(move || { let (k,i)=(kp.clone(),ip.clone()); view! { <button class="btn primary sm" on:click=move |_| {
                                        pending_b.set(Some(("/admin/appaudit/baselines/promote", k.clone(), i.clone())));
                                        confirm_b.set(Some(ConfirmSpec::new(
                                            "Trust this baseline",
                                            i.clone(),
                                            "Behaviour matching this baseline stops being treated as unusual, so activity \
                                             like it will no longer raise detections.",
                                            Reversibility::Reversible(
                                                "the baseline state can be changed again here".into()),
                                            "Promote to Trusted",
                                        ).danger()));
                                    }>"Promote to Trusted"</button> } })}
                                    {can_s.then(move || { let (k,i)=(ks.clone(),is_.clone()); view! { <button class="btn ghost sm" on:click=move |_| {
                                        pending_b.set(Some(("/admin/appaudit/baselines/suspect", k.clone(), i.clone())));
                                        confirm_b.set(Some(ConfirmSpec::new(
                                            "Mark this baseline suspicious",
                                            i.clone(),
                                            "Activity matching this baseline starts being surfaced for review, which will \
                                             increase what needs an analyst.",
                                            Reversibility::Reversible(
                                                "the baseline state can be changed again here".into()),
                                            "Mark suspicious",
                                        )));
                                    }>"Mark suspicious"</button> } })}
                                    {can_c.then(move || { let (k,i)=(kc.clone(),ic.clone()); view! { <button class="btn ghost sm" on:click=move |_| {
                                        pending_b.set(Some(("/admin/appaudit/baselines/clear", k.clone(), i.clone())));
                                        confirm_b.set(Some(ConfirmSpec::new(
                                            "Clear the suspicion",
                                            i.clone(),
                                            "The baseline returns to normal monitoring; it stops being surfaced as suspicious.",
                                            Reversibility::Reversible(
                                                "the baseline state can be changed again here".into()),
                                            "Clear suspicion",
                                        )));
                                    }>"Clear suspicion"</button> } })}
                                </td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
            <ui::ConfirmDialog spec=confirm_b on_confirm=move || {
                if let Some((path, kind, id)) = pending_b.get() { act(path, kind, id); }
            }/>
        </div>
    }.into_any()
}

/// How long a silence can last, as the menu offers it. The server refuses more
/// than a week: a silence that outlives its reason is a hole nobody remembers.
const SILENCE_HOURS: [(f64, &str); 5] = [
    (1.0, "1 hour"),
    (4.0, "4 hours"),
    (24.0, "a day"),
    (72.0, "3 days"),
    (168.0, "a week"),
];

fn silences_tab(store: Store) -> AnyView {
    let f = super::Fetch::new();
    f.load("/admin/silences".into());
    let rule = RwSignal::new(String::new());
    let host = RwSignal::new(String::new());
    let hours = RwSignal::new(SILENCE_HOURS[1].0);
    let reason = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let note = RwSignal::new(Option::<Result<String, api::ApiError>>::None);
    // One call sets and lifts: no hours means lifted.
    let set = move |rule_id: String, host: String, hours: f64, why: String| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        note.set(None);
        let mut body = json!({ "rule": rule_id, "hours": hours, "reason": why });
        if !host.is_empty() {
            body["host"] = json!(host);
        }
        leptos::task::spawn_local(async move {
            let r = api::send_post("/admin/silence", body).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    let done = if hours > 0.0 {
                        format!("{rule_id} is silenced")
                    } else {
                        format!("{rule_id} alerts again")
                    };
                    store.log_activity(done.clone(), true, String::new(), None);
                    if hours > 0.0 {
                        rule.set(String::new());
                        reason.set(String::new());
                    }
                    note.set(Some(Ok(done)));
                    f.load("/admin/silences".into());
                }
                Err(e) => {
                    store.log_activity("Changing a silence failed", false, e.to_string(), None);
                    note.set(Some(Err(e)));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"While a rule is silenced, nobody is told when it fires. It still opens investigations. Every change is announced on all notification channels and written to the audit ledger. It takes an administrator."</p>
            {move || {
                if let Some(e) = f.err.get() {
                    return super::error_state(e);
                }
                let rows = f.data.get().as_ref().and_then(Value::as_array).cloned().unwrap_or_default();
                if rows.is_empty() { return if f.loading.get() { ui::loading("loading…") } else { ui::empty("No rule is silenced.") }; }
                super::table(&["rule", "host", "until", "held back", "reason", ""],
                    rows.into_iter().map(|s| {
                        let rule_id = api::s(&s, "rule");
                        let host = api::s(&s, "host");
                        let lifted = rule_id.clone();
                        view! {
                            <tr>
                                <td class="mono">{rule_id}</td>
                                <td class="mono">{if host.is_empty() { "every host".into() } else { host }}</td>
                                <td class="mono dimtext">{api::s(&s, "until")}</td>
                                <td class="mono dimtext">{api::num(&s, "hits")}</td>
                                <td class="notes">{api::clean(&api::s(&s, "reason"))}</td>
                                <td><button class="btn ghost sm" prop:disabled=move || busy.get()
                                    on:click=move |_| set(lifted.clone(), String::new(), 0.0, String::new())>"Lift"</button></td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
            <section class="sect">
                <h3>"Silence a rule"</h3>
                <div class="card">
                    <div class="form-grid">
                        <label>"Rule ID"
                            <input class="mono" placeholder="as it stands in the investigation" prop:value=move || rule.get()
                                on:input=move |ev| rule.set(event_target_value(&ev))/>
                        </label>
                        <label>"Host"
                            <input class="mono" placeholder="every host, if left empty" prop:value=move || host.get()
                                on:input=move |ev| host.set(event_target_value(&ev))/>
                        </label>
                        <label>"For"
                            <select on:change=move |ev| {
                                hours.set(event_target_value(&ev).parse().unwrap_or(SILENCE_HOURS[1].0))
                            }>
                                {SILENCE_HOURS.into_iter().map(|(n, label)| view! {
                                    <option value=n.to_string() selected=move || hours.get() == n>{label}</option>
                                }).collect_view()}
                            </select>
                        </label>
                        <label>"Reason"
                            <input placeholder="what is going on" prop:value=move || reason.get()
                                on:input=move |ev| reason.set(event_target_value(&ev))/>
                        </label>
                    </div>
                    <div class="row">
                        <button class="btn primary" prop:disabled=move || busy.get() || rule.get().trim().is_empty()
                            on:click=move |_| set(
                                rule.get_untracked().trim().to_string(),
                                host.get_untracked().trim().to_string(),
                                hours.get_untracked(),
                                reason.get_untracked().trim().to_string(),
                            )>"Silence"</button>
                        {move || note.get().map(|r| match r { Ok(m) => ui::pill("pass", m), Err(e) => super::error_state(e) })}
                    </div>
                </div>
            </section>
        </div>
    }.into_any()
}

/// The notes about expected activity. They are written on an investigation, where
/// the rule and the address are at hand, and read and removed here.
fn known_tab(store: Store) -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/known-activity".into());
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let remove = move |id: String| {
        err.set(None);
        leptos::task::spawn_local(async move {
            let path = format!("/api/known-activity/{}/remove", api::enc(&id));
            match api::send_post(&path, json!({})).await {
                Ok(_) => {
                    store.log_activity("Known activity removed", true, String::new(), None);
                    f.load("/api/known-activity".into());
                }
                Err(e) => {
                    store.log_activity("Removing a note failed", false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"What someone here has vouched for: this rule, from this address, until this date. Such cases still open, and come last when the queue is ordered “Most unusual first”. Write a note from the investigation it is about."</p>
            {move || err.get().map(super::error_state)}
            {f.framed("known_activity", "No activity is noted as known.", move |rows| {
                super::table(&["rule", "from", "what it is", "answers for it", "noted by", "until", ""],
                    rows.into_iter().map(|n| {
                        let id = api::s(&n, "id");
                        let active = n.get("active").and_then(Value::as_bool).unwrap_or(false);
                        view! {
                            <tr>
                                <td class="mono">{api::s(&n, "rule_id")}</td>
                                <td class="mono">{api::s(&n, "source")}</td>
                                <td class="notes">{api::clean(&api::s(&n, "reason"))}</td>
                                <td>{api::clean(&api::s(&n, "owner"))}</td>
                                <td>{api::s(&n, "created_by")}</td>
                                <td class="mono dimtext">{api::s(&n, "expires_at")}{(!active).then(|| ui::pill("warn", "expired"))}</td>
                                <td><button class="btn ghost sm" on:click=move |_| remove(id.clone())>"Remove"</button></td>
                            </tr>
                        }
                    }).collect_view().into_any())
            })}
        </div>
    }.into_any()
}
