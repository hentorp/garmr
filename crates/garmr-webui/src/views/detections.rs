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
use crate::{api, ui, when, Store};

const TABS: [(&str, &str); 6] = [
    ("findings", "Findings"),
    ("proposals", "Rule proposals"),
    ("baselines", "Baselines"),
    ("silences", "Silences"),
    ("known", "Known activity"),
    ("learning", "Learned settings"),
];

pub fn view(store: Store) -> impl IntoView {
    let tab = move || super::known_tab(store.nav.param("tab"), &TABS, "findings");
    let set_tab = move |t: &'static str| store.nav.set_query(format!("tab={t}"));

    view! {
        <div class="page">
            {ui::page_header("Detections", Area::Detections.blurb())}
            {super::tabs(&TABS, tab(), set_tab)}
            {move || {
                let t = tab();
                super::tab_panel(&t, match t.as_str() {
                    "proposals" => proposals_tab(store),
                    "baselines" => baselines_tab(store),
                    "silences" => silences_tab(store),
                    "known" => known_tab(store),
                    "learning" => crate::views::learning::tab(store),
                    _ => findings_tab(),
                })
            }}
        </div>
    }
}

fn findings_tab() -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/findings".into());
    view! {
        <div>
            <p class="sub">"Things that are not like what garmr has learned to expect. A finding is a lead, not proof."</p>
            {f.framed("findings", "No findings. garmr can only point out the unusual where it has learned what is usual: the Baselines tab shows how far it has come.", |rows| {
                super::table(&["severity", "what", "machine", "how unusual, 0 to 1"],
                    rows.into_iter().map(|r| {
                        let host = r.get("event").map(|e| api::s(e, "host")).unwrap_or_default();
                        view! {
                            <tr>
                                <td>{ui::sev_badge(&api::s(&r, "band"))}</td>
                                <td>{crate::status::humanize(&api::clean(&api::s(&r, "detector")))}</td>
                                <td class="mono">{if host.is_empty() { "—".into() } else { host }}</td>
                                <td class="num">{format!("{:.2}", r.get("score").and_then(Value::as_f64).unwrap_or(0.0))}</td>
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
                    let msg = match path {
                        "/admin/rules/approve" => "Rule approved",
                        "/admin/rules/reject" => "Rule rejected",
                        _ => "Rule updated",
                    };
                    store.log_activity(msg, true, String::new(), None);
                    note.set(Some(Ok(msg.into())));
                    f.load("/api/rules/proposals".into());
                }
                Err(e) => {
                    store.log_activity("Changing the rule failed", false, e.to_string(), None);
                    note.set(Some(Err(e)));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"Rules that garmr has drafted because somebody asked. A rule does nothing until you approve it."</p>
            {move || note.get().map(|r| match r { Ok(m) => ui::pill("pass", m), Err(e) => super::error_state(e) })}
            {f.framed("proposals", "No drafts. Ask for one on the server: garmr rules propose, and then what it should catch.", move |rows| {
                super::table(&["rule", "status", "would have matched", "kind", "ID", ""],
                    rows.into_iter().map(|r| {
                        let id = api::s(&r, "id");
                        let st = api::s(&r, "status");
                        let hits = r.get("backtest").and_then(|b| b.get("hits")).and_then(Value::as_u64).unwrap_or(0);
                        let pending = st != "approved" && st != "rejected";
                        let (ia, ir) = (id.clone(), id.clone());
                        view! {
                            <tr>
                                <td>{api::clean(&api::s(&r, "title"))}</td>
                                <td>{ui::pill(crate::status::proposal_class(&st), crate::status::humanize(&st))}</td>
                                <td>{ui::count(hits as i64, "past event", "past events")}</td>
                                <td class="dimtext">{crate::status::humanize(&api::s(&r, "kind"))}</td>
                                <td class="mono dimtext">{api::short(&r, "id")}</td>
                                <td>{pending.then(move || view! {
                                    <button class="btn primary sm" on:click=move |_| {
                                        pending_rule.set(Some(("/admin/rules/approve", ia.clone())));
                                        confirm.set(Some(ConfirmSpec::new(
                                            "Approve this rule",
                                            ia.clone(),
                                            "garmr starts to use the rule, and opens investigations when \
                                             it matches.",
                                            Reversibility::Reversible(
                                                "the rule can be turned off again".into()),
                                            "Approve rule",
                                        )));
                                    }>"Approve"</button>
                                    <button class="btn ghost sm" on:click=move |_| {
                                        pending_rule.set(Some(("/admin/rules/reject", ir.clone())));
                                        confirm.set(Some(ConfirmSpec::new(
                                            "Reject this rule",
                                            ir.clone(),
                                            "The suggestion is dropped. What the rule would have found \
                                             stays unfound.",
                                            Reversibility::Reversible(
                                                "garmr can suggest it again".into()),
                                            "Reject rule",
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
                    let msg = match path {
                        "/admin/appaudit/baselines/promote" => "Approved as normal",
                        "/admin/appaudit/baselines/suspect" => "Set aside",
                        "/admin/appaudit/baselines/clear" => "Taken back",
                        _ => "Baseline updated",
                    };
                    store.log_activity(msg, true, id.clone(), None);
                    note.set(Some(Ok(msg.into())));
                    f.load("/api/appaudit/baselines".into());
                }
                Err(e) => {
                    store.log_activity("Changing the baseline failed", false, e.to_string(), None);
                    note.set(Some(Err(e)));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"What garmr has learned to be normal for each user, program and machine. It compares new events only with what has been approved."</p>
            {move || note.get().map(|r| match r { Ok(m) => ui::pill("pass", m), Err(e) => super::error_state(e) })}
            {move || {
                if let Some(e) = f.err.get() {
                    if e.status == 404 { return ui::disabled_panel("Application audit", &crate::caps::FeatureState{ state:"disabled".into(), reason: Some("Turn on Application audit under System › Configuration.".into())}); }
                    return super::error_state(e);
                }
                let rows = f.rows("baselines");
                if rows.is_empty() { return if f.loading.get() { ui::loading("loading…") } else { ui::empty("Nothing learned yet. garmr learns on its own as events arrive.") }; }
                super::table(&["who or what", "kind", "state", "learned from", ""],
                    rows.into_iter().map(|b| {
                        let kind = api::s(&b, "kind");
                        let id = api::s(&b, "id");
                        let state = api::s(&b, "state");
                        let stats = format!("{} over {}",
                            ui::count(api::num(&b, "observations"), "event", "events"),
                            ui::count(api::num(&b, "span_days"), "day", "days"));
                        let can_p = state == "Candidate";
                        let can_s = state == "Candidate" || state == "Trusted";
                        let can_c = state == "Suspicious";
                        let (kp, ip) = (kind.clone(), id.clone());
                        let (ks, is_) = (kind.clone(), id.clone());
                        let (kc, ic) = (kind.clone(), id.clone());
                        view! {
                            <tr>
                                <td class="mono">{id}</td>
                                <td>{crate::event::field_name(&kind)}</td>
                                <td>{ui::baseline_badge(&state)}</td>
                                <td class="dimtext">{stats}</td>
                                <td>
                                    {can_p.then(move || { let (k,i)=(kp.clone(),ip.clone()); view! { <button class="btn primary sm" on:click=move |_| {
                                        pending_b.set(Some(("/admin/appaudit/baselines/promote", k.clone(), i.clone())));
                                        confirm_b.set(Some(ConfirmSpec::new(
                                            "Approve this as normal",
                                            i.clone(),
                                            "garmr compares new events with this from now on. What is like it raises \
                                             nothing; what is not like it is shown to you.",
                                            Reversibility::Reversible(
                                                "it can be changed back here".into()),
                                            "Approve as normal",
                                        ).danger()));
                                    }>"Approve as normal"</button> } })}
                                    {can_s.then(move || { let (k,i)=(ks.clone(),is_.clone()); view! { <button class="btn ghost sm" on:click=move |_| {
                                        pending_b.set(Some(("/admin/appaudit/baselines/suspect", k.clone(), i.clone())));
                                        confirm_b.set(Some(ConfirmSpec::new(
                                            "Set aside what is learned",
                                            i.clone(),
                                            "For an account or a machine that may be in the wrong hands. garmr stops \
                                             comparing new events with what it has learned, so nothing is reported \
                                             as unusual for it until you take it back and approve it.",
                                            Reversibility::Reversible(
                                                "it can be changed back here".into()),
                                            "Set aside",
                                        )));
                                    }>"Set aside"</button> } })}
                                    {can_c.then(move || { let (k,i)=(kc.clone(),ic.clone()); view! { <button class="btn ghost sm" on:click=move |_| {
                                        pending_b.set(Some(("/admin/appaudit/baselines/clear", k.clone(), i.clone())));
                                        confirm_b.set(Some(ConfirmSpec::new(
                                            "Take back what is learned",
                                            i.clone(),
                                            "garmr goes on learning. It compares new events with this again once you approve it as normal.",
                                            Reversibility::Reversible(
                                                "it can be changed back here".into()),
                                            "Take back",
                                        )));
                                    }>"Take back"</button> } })}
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
            <p class="sub">"A silenced rule still opens investigations, but nobody gets a message about them. Only an administrator can silence a rule, and everybody who gets alerts is told."</p>
            {move || {
                if let Some(e) = f.err.get() {
                    return super::error_state(e);
                }
                let rows = f.data.get().as_ref().and_then(Value::as_array).cloned().unwrap_or_default();
                if rows.is_empty() { return if f.loading.get() { ui::loading("loading…") } else { ui::empty("No rule is silenced.") }; }
                super::table(&["rule", "host", "until", "messages held back", "reason", ""],
                    rows.into_iter().map(|s| {
                        let rule_id = api::s(&s, "rule");
                        let host = api::s(&s, "host");
                        let lifted = rule_id.clone();
                        view! {
                            <tr>
                                <td class="mono">{rule_id}</td>
                                <td class="mono">{if host.is_empty() { "every host".into() } else { host }}</td>
                                <td class="time">{when::when(&api::s(&s, "until"))}</td>
                                <td class="num">{api::num(&s, "hits")}</td>
                                <td class="notes">{api::clean(&api::s(&s, "reason"))}</td>
                                <td><button class="btn ghost sm" prop:disabled=move || busy.get()
                                    on:click=move |_| set(lifted.clone(), String::new(), 0.0, String::new())>"Lift"</button></td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
            <section class="sect">
                <h2>"Silence a rule"</h2>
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
            <p class="sub">"What somebody here has said to expect. It still opens an investigation, which comes last in the order “Most unusual first”. You add to this list from the investigation in question."</p>
            {move || err.get().map(super::error_state)}
            {f.framed("known_activity", "Nothing is noted as expected.", move |rows| {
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
                                <td class="time">{when::when(&api::s(&n, "expires_at"))}{(!active).then(|| ui::pill("warn", "expired"))}</td>
                                <td><button class="btn ghost sm" on:click=move |_| remove(id.clone())>"Remove"</button></td>
                            </tr>
                        }
                    }).collect_view().into_any())
            })}
        </div>
    }.into_any()
}
