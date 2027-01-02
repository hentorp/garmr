// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Users — the people and accounts directory (db users, staff/caseworkers, data
//! subjects, service accounts) and per-user detail: behaviour, risk, baseline
//! maturity, cases, and the available monitoring lifecycle.
//!
//! There is no dedicated user-CRUD API; the directory is derived from the
//! application-audit behavioral baselines + the RBA risk axis (the entities garmr
//! actually knows about), and each user resolves to its entity page. The one
//! genuine monitoring control today is the baseline trust lifecycle
//! (heighten / clear), which the server admin surface exposes.

use leptos::prelude::*;
use serde_json::Value;

use crate::route::{Area, View};
use crate::{api, ui, when, Store};

/// Kinds from the baseline plane that represent people/accounts.
fn is_user_kind(kind: &str) -> bool {
    matches!(
        kind,
        "User" | "Staff" | "Person" | "DbUser" | "ServiceAccount" | "user" | "staff" | "person"
    )
}

pub fn list_view(store: Store) -> impl IntoView {
    let baselines = super::Fetch::new();
    let risk = super::Fetch::new();
    let reload = move || {
        baselines.load("/api/appaudit/baselines".into());
        risk.load("/api/risk".into());
    };
    reload();
    // The text filter lives in the URL: it still narrows the list as you type,
    // but committing it — Enter, or moving focus away — publishes, so the next
    // query write (a time-range chip) cannot quietly erase it, and a filtered
    // list is a link worth sharing.
    let text = RwSignal::new(store.nav.param_untracked("q").unwrap_or_default());
    let commit_text = move || {
        store.nav.record_query(super::publish_query(
            &[("q", text.get_untracked())],
            &store.nav.query.get_untracked(),
        ));
    };

    view! {
        <div class="page">
            <div class="page-header row">
                <div class="grow"><h1>"Users"</h1><div class="sub">{Area::Users.blurb()}</div></div>
                <button class="btn ghost" on:click=move |_| reload()>{ui::refresh_label("Refresh")}</button>
            </div>
            {move || store.caps.get().and_then(|c| {
                let fs = c.feature("app_audit");
                (fs.state == "disabled").then(|| ui::disabled_panel("Application audit", &fs))
            })}
            <div class="filterbar">
                <input type="search" class="grow" aria-label="Search the list" placeholder="Name"
                    prop:value=move || text.get() on:input=move |ev| text.set(event_target_value(&ev))
                    on:change=move |_| commit_text()/>
            </div>
            {move || {
                if let Some(e) = baselines.err.get() {
                    if e.status == 404 {
                        return ui::empty("garmr is not set up to follow users. An administrator can turn it on under System › Configuration, Application audit.");
                    }
                    return super::error_state(e);
                }
                // Risk-by-subject lookup for the staff/user axis.
                let risk_of: std::collections::HashMap<String, (f64, bool)> = risk.rows("risk")
                    .into_iter()
                    .filter(|r| matches!(api::s(r, "kind").as_str(), "staff" | "user"))
                    .map(|r| (api::s(&r, "host"),
                        (r.get("score").and_then(Value::as_f64).unwrap_or(0.0),
                         r.get("over_threshold").and_then(Value::as_bool).unwrap_or(false))))
                    .collect();
                let tq = text.get().to_lowercase();
                let rows: Vec<Value> = baselines.rows("baselines").into_iter()
                    .filter(|b| is_user_kind(&api::s(b, "kind")))
                    .filter(|b| tq.is_empty() || api::s(b, "id").to_lowercase().contains(&tq))
                    .collect();
                if rows.is_empty() {
                    if baselines.loading.get() { return ui::loading("loading users…"); }
                    return ui::empty("Nobody yet. Users show up here on their own once garmr has received events about what they do.");
                }
                super::table(&["user", "kind", "risk", "habits", "events seen"],
                    rows.into_iter().map(|b| {
                        let id = api::s(&b, "id");
                        let idc = id.clone();
                        let kind = api::s(&b, "kind");
                        let state = api::s(&b, "state");
                        let (score, over) = risk_of.get(&id).copied().unwrap_or((0.0, false));
                        view! {
                            <tr class="rowlink" on:click=move |_| store.nav.go(View::User(idc.clone()))>
                                <td class="mono">
                                    <ui::ViewLink view=View::User(id.clone()) class="rowtarget">
                                        {id.clone()}
                                    </ui::ViewLink>
                                </td>
                                <td>{ui::pill("dim", crate::status::humanize(&kind))}</td>
                                <td>{if over { ui::pill("bad", format!("{score:.0}, over the limit")) } else { view! { <span>{format!("{score:.0}")}</span> }.into_any() }}</td>
                                <td>{ui::baseline_badge(&state)}</td>
                                <td class="num">{api::num(&b, "observations").to_string()}</td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
        </div>
    }
}

pub fn detail_view(store: Store, name: String) -> impl IntoView {
    let entity = super::Fetch::new();
    let baselines = super::Fetch::new();
    // Probe the most specific kind first; keep whichever resolves.
    let resolved = RwSignal::new(Option::<String>::None);
    {
        let name = name.clone();
        leptos::task::spawn_local(async move {
            for kind in ["staff", "person", "user"] {
                if let Ok(v) =
                    api::send_get(&format!("/api/entity/{}/{}", kind, api::enc(&name))).await
                {
                    // has data if any cases or activity
                    let has = !super::arr(&v, "cases").is_empty()
                        || !super::arr(&v, "recent_events").is_empty()
                        || v.get("activity").is_some();
                    if has {
                        resolved.set(Some(kind.to_string()));
                        entity.data.set(Some(v));
                        return;
                    }
                }
            }
            // Fall back to user even if empty, so the page renders something.
            if let Ok(v) = api::send_get(&format!("/api/entity/user/{}", api::enc(&name))).await {
                resolved.set(Some("user".into()));
                entity.data.set(Some(v));
            } else {
                entity.err.set(Some(api::ApiError {
                    status: 404,
                    message: "user not found".into(),
                }));
            }
        });
    }
    baselines.load(baseline_of(&name));
    let (name_hdr, name_page, name_learned) = (name.clone(), name.clone(), name.clone());
    // Nothing can be compared with, or watched against, a habit nobody has learned.
    let learned = Memo::new(move |_| {
        baselines
            .rows("baselines")
            .iter()
            .any(|b| api::s(b, "id") == name_learned && is_user_kind(&api::s(b, "kind")))
    });

    view! {
        <div class="page">
            {ui::page_header(name_hdr.clone(), "")}
            // What they have done comes first. What is usual for them matters once
            // there is something to hold against it.
            {move || {
                if let Some(e) = entity.err.get() { return super::error_state(e); }
                match (resolved.get(), entity.data.get()) {
                    (Some(kind), Some(p)) => crate::views::entity::entity_page(store, &kind, &name_page, &p),
                    _ => ui::loading("loading…"),
                }
            }}
            <section class="sect">
                <h2>"What is usual for them"{ui::help_tip("garmr learns what each account normally does: which programs and tables it uses, at which hours, and how much it reads. Once it has seen enough, it can tell when something is out of the ordinary.")}</h2>
                {move || if learned.get() {
                    view! {
                        {behavioral_panel(name.clone())}
                        {monitoring_panel(store, name.clone(), baselines)}
                        {peer_panel(name.clone())}
                    }.into_any()
                } else if let Some(e) = baselines.err.get() {
                    // "Nothing is learned" and "garmr could not say" are different news.
                    if e.status == 404 {
                        ui::empty("garmr is not set up to learn what users do. An administrator can turn it on under System › Configuration, Application audit.")
                    } else {
                        super::error_state(e)
                    }
                } else if baselines.data.get().is_none() {
                    ui::loading("loading…")
                } else {
                    ui::empty("garmr has not seen enough of them to say. It learns on its own as events arrive.")
                }}
            </section>
        </div>
    }
}

/// Behavioral profile (Phase B / DoD 3): the learned per-dimension footprint (the
/// apps/objects/schemas/databases/fingerprints/operations/clients the user
/// touches), the hour-of-day + weekday activity, the rows/bytes-read volume, and a
/// bounded sensitive-activity summary (exports / privilege / bulk / admin / denied).
/// Read-only — from `GET /api/users/:id`.
fn behavioral_panel(name: String) -> AnyView {
    let f = super::Fetch::new();
    f.load(format!("/api/users/{}", api::enc(&name)));
    view! {
        <div class="card">
            {move || {
                if let Some(e) = f.err.get() {
                    if e.status == 404 {
                        return ui::empty("garmr has not seen enough of them to say.");
                    }
                    return super::error_state(e);
                }
                match f.data.get() {
                    None => ui::loading("loading…"),
                    Some(d) => profile_body(&d),
                }
            }}
        </div>
    }
    .into_any()
}

fn profile_body(d: &Value) -> AnyView {
    let state = api::s(d, "state");
    let degraded = d
        .get("data_quality_degraded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tod = d.get("time_of_day").cloned().unwrap_or(Value::Null);
    let vol = d.get("volume").cloned().unwrap_or(Value::Null);
    let sa = d.get("sensitive_activity").cloned().unwrap_or(Value::Null);
    view! {
        <div class="row">
            {ui::baseline_badge(&state)}
            <span class="dimtext">{format!("Learned from {} over {}, out of {}",
                ui::count(api::num(d, "observations"), "event", "events"),
                ui::count(api::num(d, "span_days"), "day", "days"),
                ui::count(api::num(d, "distinct_sources"), "source", "sources"))}</span>
            {degraded.then(|| ui::pill("warn", "some events were incomplete"))}
        </div>

        <h3>"What they use"</h3>
        {footprint_cards(d)}

        {(!tod.is_null()).then(|| view! {
            <h3>"When they are active, in UTC"</h3>
            {hour_hist(&tod)}
        })}

        {(!vol.is_null() && (vol.get("rows_read").is_some() || vol.get("bytes_read").is_some())).then(|| view! {
            <h3>"How much they read"</h3>
            <div class="row">
                {vol.get("rows_read").map(|r| view! { <span class="dimtext">"Rows at a time, on average and at most"</span><span>{format!("{:.0} and {:.0}", fnum(r, "mean"), fnum(r, "max"))}</span> })}
                {vol.get("bytes_read").map(|r| view! { <span class="dimtext">"Bytes at a time, on average and at most"</span><span>{format!("{:.0} and {:.0}", fnum(r, "mean"), fnum(r, "max"))}</span> })}
            </div>
        })}

        {(!sa.is_null()).then(|| sensitive_section(&sa))}
    }
    .into_any()
}

/// One card per categorical dimension with any values: its cardinality + top values.
fn footprint_cards(d: &Value) -> AnyView {
    const DIMS: &[(&str, &str)] = &[
        ("clients", "Programs"),
        ("objects", "Tables and other data"),
        ("schemas", "Schemas"),
        ("databases", "Databases"),
        ("query_fingerprints", "Kinds of query"),
        ("operations", "Operations"),
        ("source_hosts", "From machines"),
        ("subject_types", "Kinds of person looked up"),
    ];
    let fp = d.get("footprint").cloned().unwrap_or(Value::Null);
    let cards: Vec<AnyView> = DIMS
        .iter()
        .filter_map(|(key, label)| {
            let dim = fp.get(*key).cloned().unwrap_or(Value::Null);
            let distinct = api::num(&dim, "distinct");
            if distinct == 0 {
                return None;
            }
            let dropped = api::num(&dim, "dropped");
            let top = super::arr(&dim, "top");
            Some(view! {
                <div class="card">
                    <div class="row"><strong>{*label}</strong>
                        <span class="mono dimtext">{if dropped > 0 { format!("{distinct} different, {dropped} more not kept") } else { format!("{distinct} different") }}</span>
                    </div>
                    <dl class="fields">
                        {top.into_iter().take(6).map(|t| {
                            let v = api::s(&t, "value");
                            view! { <dt class="mono">{if v.is_empty() { "—".into() } else { v }}</dt><dd class="mono dimtext">{api::num(&t, "count").to_string()}</dd> }
                        }).collect_view()}
                    </dl>
                </div>
            }.into_any())
        })
        .collect();
    if cards.is_empty() {
        return ui::empty("Nothing learned yet.");
    }
    view! { <div class="cardrow">{cards}</div> }.into_any()
}

/// A 24-bar hour-of-day histogram. Only a bar's height is inline, since it is the
/// data; every bar carries its own hour and count on hover.
fn hour_hist(tod: &Value) -> AnyView {
    let hours: Vec<i64> = super::arr(tod, "hour")
        .iter()
        .map(|v| v.as_i64().unwrap_or(0))
        .collect();
    let max = hours.iter().copied().max().unwrap_or(0).max(1);
    let busiest = hours.iter().position(|c| *c == max).unwrap_or(0);
    let label = format!("Events by hour of day. Busiest at {busiest:02}:00 with {max} events.");
    view! {
        <div class="hours" role="img" aria-label=label>
            {(0..24).map(|h| {
                let c = hours.get(h).copied().unwrap_or(0);
                let pct = (c as f64 / max as f64 * 100.0).max(3.0);
                view! {
                    <span title=format!("{h:02}:00, {c} events")
                        style=format!("height:{pct}%")></span>
                }
            }).collect_view()}
        </div>
        <div class="hours-scale" aria-hidden="true">
            {["00", "06", "12", "18", "24"].map(|h| view! { <span>{h}</span> })}
        </div>
    }
    .into_any()
}

/// A JSON float field (the volume stats are `f64`; `api::num` is integer-only).
fn fnum(v: &Value, k: &str) -> f64 {
    v.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}

fn sensitive_section(sa: &Value) -> AnyView {
    let hours = api::num(sa, "window_hours");
    let window = if hours < 24 {
        ui::count(hours, "hour", "hours")
    } else {
        ui::count(hours / 24, "day", "days")
    };
    let user_events = api::num(sa, "user_events");
    let truncated = sa
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let recent = super::arr(sa, "recent");
    let tile = |k: &str, key: &str, bad: bool| {
        let n = api::num(sa, key);
        // A count is not a verdict. Only what was refused or went wrong is worth a look.
        let cls = if bad && n > 0 { "warn" } else { "dim" };
        ui::metric(k.to_string(), n.to_string(), cls, None)
    };
    view! {
        <h3>{format!("Sensitive things they did in the last {window}, out of {}", ui::count(user_events, "event", "events"))}</h3>
        {truncated.then(|| ui::banner("warn", "There was more than garmr counts at a time, so the oldest may be missing here. What they usually use, above, is complete."))}
        <div class="tiles">
            {tile("exports", "exports", false)}
            {tile("with high privileges", "privileged", false)}
            {tile("administrative", "administrative", false)}
            {tile("large reads", "bulk", false)}
            {tile("denied", "denied", true)}
            {tile("failed", "failed", true)}
        </div>
        {if recent.is_empty() {
            ui::empty("No exports, no high privileges, nothing denied.")
        } else {
            super::table(&["time", "did", "to what", "outcome", "marked as"],
                recent.into_iter().map(|r| {
                    let outcome = api::s(&r, "outcome");
                    let oc = if outcome == "success" { "pass" } else if outcome == "denied" || outcome == "failure" || outcome == "error" { "bad" } else { "dim" };
                    let flags = super::applications::marks(&r, &outcome);
                    view! {
                        <tr>
                            <td class="time">{when::when(&api::s(&r, "ts"))}</td>
                            <td class="dimtext">{api::s(&r, "operation")}</td>
                            <td class="mono dimtext">{api::s(&r, "object")}</td>
                            <td>{ui::pill(oc, if outcome.is_empty() { "—".into() } else { outcome })}</td>
                            <td class="dimtext">{flags}</td>
                        </tr>
                    }
                }).collect_view().into_any())
        }}
    }
    .into_any()
}

/// Peer comparison (Phase 9): compare this user against a peer group (a role) via
/// `GET /api/appaudit/peers`. Shows values the user uses that no trusted peer does,
/// and is explicit about abstaining when either baseline is not yet Trusted.
fn peer_panel(name: String) -> AnyView {
    let group = RwSignal::new(String::new());
    let out = RwSignal::new(Option::<Result<Value, api::ApiError>>::None);
    let busy = RwSignal::new(false);
    let run = move |_| {
        let g = group.get();
        if g.trim().is_empty() {
            return;
        }
        let url = format!(
            "/api/appaudit/peers?user={}&group={}&kind=role",
            api::enc(&name),
            api::enc(g.trim())
        );
        busy.set(true);
        out.set(None);
        leptos::task::spawn_local(async move {
            let r = api::send_get(&url).await;
            busy.set(false);
            out.set(Some(r));
        });
    };
    view! {
        <div class="card">
            <div class="card-head"><h3>"Compared with others in the same role"</h3>
            </div>
            <p class="dimtext">"Shows what this account uses that nobody else in the role does."</p>
            <div class="row">
                <input type="text" class="grow" aria-label="Role to compare with" placeholder="Role"
                    prop:value=move || group.get() on:input=move |ev| group.set(event_target_value(&ev))/>
                <button class="btn primary" on:click=run prop:disabled=move || busy.get()>
                    {move || if busy.get() { "Comparing…" } else { "Compare" }}
                </button>
            </div>
            {move || out.get().map(|r| match r {
                Err(e) => super::error_state(e),
                Ok(v) => peer_result(&v),
            })}
        </div>
    }
    .into_any()
}

fn peer_result(v: &Value) -> AnyView {
    let authoritative = v
        .get("authoritative")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pg = v.get("peer_group").cloned().unwrap_or(Value::Null);
    let peer_mat = api::s(&pg, "maturity");
    let user_mat = v
        .get("user")
        .map(|u| api::s(u, "maturity"))
        .unwrap_or_default();
    let reason = v
        .get("abstain_reason")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    view! {
        <div>
            <div class="row resultmeta">
                {if authoritative { ui::pill("pass", "enough is known") } else { ui::pill("dim", "too little is known") }}
                <span class="dimtext">{format!("The account: {user_mat}. The role: {peer_mat}.")}</span>
            </div>
            {(!authoritative).then(|| view! { <p class="dimtext">{reason.clone()}</p> })}
            {authoritative.then(|| {
                let dims = super::arr(v, "dimensions");
                super::table(&["what", "only this account uses"],
                    dims.into_iter().map(|d| {
                        let dim = api::s(&d, "dimension");
                        let vals = super::arr(&d, "user_only").iter()
                            .filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>();
                        let shown = if vals.is_empty() { "—".to_string() } else { vals.join(", ") };
                        view! { <tr><td>{crate::status::humanize(&dim)}</td><td class="mono">{shown}</td></tr> }
                    }).collect_view().into_any())
            })}
        </div>
    }.into_any()
}

/// Where what is learned about one account is read. Asking for it by name also
/// finds the account beyond the first page of a large installation.
fn baseline_of(name: &str) -> String {
    format!("/api/appaudit/baselines?id={}", api::enc(name))
}

/// Whether garmr goes by what it has learned about this account. Setting it aside
/// is for an account in the wrong hands: it stops the comparison, it does not
/// sharpen it, and the words must say so.
fn monitoring_panel(store: Store, name: String, baselines: super::Fetch) -> AnyView {
    let note = RwSignal::new(Option::<Result<String, api::ApiError>>::None);
    // Capture only Copy values so `act` is Copy and usable from several buttons;
    // the entity name and kind are passed per-call.
    let act = move |path: &'static str, kind: String, name: String| {
        note.set(None);
        leptos::task::spawn_local(async move {
            let body = serde_json::json!({ "kind": kind, "id": name.clone() });
            match api::send_post(path, body).await {
                Ok(_) => {
                    store.log_activity(
                        if path.ends_with("clear") {
                            "Learned behaviour taken back"
                        } else {
                            "Learned behaviour set aside"
                        },
                        true,
                        name.clone(),
                        None,
                    );
                    note.set(Some(Ok(if path.ends_with("clear") {
                        "taken back".to_string()
                    } else {
                        "set aside".to_string()
                    })));
                    baselines.load(baseline_of(&name));
                }
                Err(e) => {
                    store.log_activity(
                        "Changing what garmr has learned failed",
                        false,
                        e.to_string(),
                        None,
                    );
                    note.set(Some(Err(e)));
                }
            }
        });
    };

    view! {
        <div class="card">
            <div class="card-head"><h3>"If somebody else may be using the account"</h3></div>
            {move || {
                let b = baselines.rows("baselines").into_iter()
                    .find(|b| api::s(b, "id") == name && is_user_kind(&api::s(b, "kind")));
                match b {
                    None => ui::empty("garmr has not seen enough of them to say.").into_any(),
                    Some(b) => {
                        let kind = api::s(&b, "kind");
                        let state = api::s(&b, "state");
                        let can_heighten = state == "Candidate" || state == "Trusted";
                        let can_clear = state == "Suspicious";
                        let (k1, k2) = (kind.clone(), kind.clone());
                        let (n1, n2) = (name.clone(), name.clone());
                        view! {
                            <p class="dimtext">{if can_clear {
                                "What garmr has learned about this account is set aside. Until you take it back and approve it under Detections, Baselines, garmr does not tell you when the account does something new, at odd hours or more than usual. Every other rule works as before."
                            } else {
                                "Then garmr may have learned an intruder's habits as theirs. Set aside what is learned, and garmr stops comparing with it: until you take it back and approve it, you are not told when the account does something new, at odd hours or more than usual. Every other rule works as before. It is written to the audit ledger."
                            }}</p>
                            <div class="row">
                                {can_heighten.then(move || view! {
                                    <button class="btn warn" on:click=move |_| act("/admin/appaudit/baselines/suspect", k1.clone(), n1.clone())>"Set aside what is learned"</button>
                                })}
                                {can_clear.then(move || view! {
                                    <button class="btn primary" on:click=move |_| act("/admin/appaudit/baselines/clear", k2.clone(), n2.clone())>"Take it back"</button>
                                })}
                                {move || note.get().map(|r| match r {
                                    Ok(m) => ui::pill("pass", m),
                                    Err(e) => super::error_state(e),
                                })}
                            </div>
                        }.into_any()
                    }
                }
            }}
        </div>
    }
    .into_any()
}
