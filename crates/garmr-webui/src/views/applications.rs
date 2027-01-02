// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Applications — the reconciled application inventory (DoD 4). It matches the
//! declared applications (catalog) against the observed ones (behavioral
//! baselines plus recent activity), so an operator sees governance gaps: shadow
//! apps that are active but undeclared, and dormant apps that are declared but
//! idle, rather than just a host event-count. Per-application detail shows the
//! declaration, the baseline footprint (what the app touches), its top users and
//! objects, and recent activity. Read-only: declaring an application is a governed
//! registry promotion.

use leptos::prelude::*;
use serde_json::Value;

use crate::route::{Area, View};
use crate::{api, ui, when, Store};

/// The governance badges for a row/detail (declared / shadow / dormant / active).
fn governance_badges(r: &Value) -> AnyView {
    let declared = r.get("declared").and_then(Value::as_bool).unwrap_or(false);
    let dormant = r.get("dormant").and_then(Value::as_bool).unwrap_or(false);
    view! {
        <span class="row">
            {if declared { ui::pill("pass", "known") } else { ui::pill("warn", "not in the catalog") }}
            {dormant.then(|| ui::pill("dim", "not in use"))}
        </span>
    }
    .into_any()
}

pub fn list_view(store: Store) -> impl IntoView {
    let f = super::Fetch::new();
    let reload = move || f.load("/api/applications".into());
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
                <div class="grow"><h1>"Applications"</h1><div class="sub">{Area::Applications.blurb()}</div></div>
                <button class="btn ghost" on:click=move |_| reload()>{ui::refresh_label("Refresh")}</button>
            </div>
            {move || store.caps.get().and_then(|c| {
                let fs = c.feature("app_audit");
                (fs.state == "disabled").then(|| ui::disabled_panel("Application audit", &fs))
            })}
            <div class="filterbar">
                <input type="search" class="grow" aria-label="Search the list" placeholder="Name, owner or team"
                    prop:value=move || text.get() on:input=move |ev| text.set(event_target_value(&ev))
                    on:change=move |_| commit_text()/>
            </div>
            {move || {
                if let Some(e) = f.err.get() {
                    if e.status == 404 { return ui::empty("garmr is not set up to follow applications. An administrator can turn it on under System › Configuration, Application audit."); }
                    return super::error_state(e);
                }
                let tq = text.get().to_lowercase();
                let rows: Vec<Value> = f.rows("applications").into_iter()
                    .filter(|r| {
                        if tq.is_empty() { return true; }
                        [api::s(r, "name"), api::s(r, "owner"),
                         super::arr(r, "team").iter().filter_map(|t| t.as_str()).collect::<Vec<_>>().join(" ")]
                            .iter().any(|s| s.to_lowercase().contains(&tq))
                    })
                    .collect();
                if rows.is_empty() {
                    if f.loading.get() { return ui::loading("loading application inventory…"); }
                    return ui::empty("None yet. An application shows up here when it is in your catalog, or when garmr sees it use your data.");
                }
                let meta = f.data.get();
                let (dec, obs) = meta.as_ref()
                    .map(|v| (api::num(v, "declared_total"), api::num(v, "observed_total")))
                    .unwrap_or((0, 0));
                view! {
                    <div class="row resultmeta"><span class="dimtext">{format!("{}. {dec} in the catalog, {obs} seen in use.",
                        ui::count(rows.len() as i64, "application", "applications"))}</span></div>
                    {super::table(&["application", "in the catalog", "activity", "last seen", "habits"],
                        rows.into_iter().map(|r| {
                            let name = api::s(&r, "name");
                            let nc = name.clone();
                            let owner = api::s(&r, "owner");
                            let team = super::arr(&r, "team").iter().filter_map(|t| t.as_str().map(String::from)).collect::<Vec<_>>().join(", ");
                            let act = r.get("activity").cloned().unwrap_or(Value::Null);
                            let bl = r.get("baseline").cloned().unwrap_or(Value::Null);
                            let last = api::s(&act, "last");
                            view! {
                                <tr class="rowlink" on:click=move |_| store.nav.go(View::Application(nc.clone()))>
                                    <td>
                                        <div class="mono">
                                            <ui::ViewLink view=View::Application(name.clone()) class="rowtarget">
                                                {if name.is_empty() { "—".to_string() } else { name.clone() }}
                                            </ui::ViewLink>
                                        </div>
                                        <div class="dimtext">{if owner.is_empty() && team.is_empty() { String::new() } else if team.is_empty() { owner } else { format!("{owner}, {team}") }}</div>
                                    </td>
                                    <td>{governance_badges(&r)}</td>
                                    <td>
                                        {ui::count(api::num(&act, "events"), "event", "events")}
                                        <div class="dimtext">{format!("{}, {}",
                                            ui::count(api::num(&act, "distinct_users"), "user", "users"),
                                            ui::count(api::num(&act, "distinct_objects"), "table", "tables"))}</div>
                                    </td>
                                    <td class="time">{when::when(&last)}</td>
                                    <td>{ui::baseline_badge(&api::s(&bl, "state"))}</td>
                                </tr>
                            }
                        }).collect_view().into_any())}
                }.into_any()
            }}
        </div>
    }
}

pub fn detail_view(_store: Store, name: String) -> impl IntoView {
    let f = super::Fetch::new();
    f.load(format!("/api/applications/{}", api::enc(&name)));
    view! {
        <div class="page">
            {move || {
                if let Some(e) = f.err.get() {
                    if e.status == 404 { return ui::empty(api::clean(&e.message)); }
                    return super::error_state(e);
                }
                match f.data.get() {
                    None => ui::loading("loading application…"),
                    Some(d) => app_detail(&d),
                }
            }}
        </div>
    }
}

fn app_detail(d: &Value) -> AnyView {
    let name = api::s(d, "name");
    let declared = d.get("declared").and_then(Value::as_bool).unwrap_or(false);
    let decl = d.get("declaration").cloned().unwrap_or(Value::Null);
    let bl = d.get("baseline").cloned().unwrap_or(Value::Null);
    let fp = d.get("footprint").cloned().unwrap_or(Value::Null);
    let sum = d.get("activity_summary").cloned().unwrap_or(Value::Null);
    let truncated = d.get("truncated").and_then(Value::as_bool).unwrap_or(false);
    view! {
        {ui::page_header(if name.is_empty() { "—".into() } else { name.clone() }, "")}
        <div class="row">{governance_badges(d)}</div>

        {(!declared).then(|| ui::banner("warn", "This application uses your data, and it is not in your catalog. Find out whose it is, and add it."))}

        <div class="card">
            <div class="card-head"><h2>"In the catalog"</h2></div>
            {if declared && !decl.is_null() {
                ui::kv_list(vec![
                    ("Owner", opt(&decl, "owner")),
                    ("Team", {
                        let team: Vec<String> = super::arr(&decl, "team").iter().filter_map(|t| t.as_str().map(String::from)).collect();
                        if team.is_empty() { "—".into() } else { team.join(", ") }
                    }),
                    ("What it is for", opt(&decl, "business_purpose")),
                    ("Description", opt(&decl, "description")),
                ])
            } else {
                ui::empty("Not there.")
            }}
        </div>

        {(!bl.is_null()).then(|| view! {
            <div class="card">
                <div class="row">
                    {ui::baseline_badge(&api::s(&bl, "state"))}
                    <span class="dimtext">{format!("Learned from {} over {}",
                        ui::count(api::num(&bl, "observations"), "event", "events"),
                        ui::count(api::num(&bl, "span_days"), "day", "days"))}</span>
                </div>
                <h3>"What it uses"</h3>
                {footprint_cards(&fp)}
            </div>
        })}

        <h2>{format!("Lately: {}", ui::count(api::num(&sum, "events"), "event", "events"))}</h2>
        {truncated.then(|| ui::banner("warn", "There was more than garmr counts at a time, so the oldest may be missing here."))}
        <div class="tiles">
            {ui::metric("users", api::num(&sum, "distinct_users").to_string(), "dim", None)}
            {atile(&sum, "exports", false)}
            {atile(&sum, "privileged", false)}
            {atile(&sum, "denied", true)}
            {atile(&sum, "failed", true)}
        </div>

        <div class="row">
            <section class="sect grow"><h2>"Who uses it"</h2>{top_list(&super::arr(d, "top_users"))}</section>
            <section class="sect grow"><h2>"What it reaches"</h2>{top_list(&super::arr(d, "top_objects"))}</section>
        </div>

        <section class="sect">
            <h2>"Recent access"</h2>
            {let recent = super::arr(d, "recent");
             if recent.is_empty() {
                ui::empty("None lately.")
             } else {
                super::table(&["time", "who", "did", "to what", "outcome", "marked as"],
                    recent.iter().map(|a| {
                        let outcome = api::s(a, "outcome");
                        let oc = if outcome == "success" { "pass" } else if outcome == "denied" || outcome == "failure" || outcome == "error" { "bad" } else { "dim" };
                        let flags = marks(a, &outcome);
                        view! {
                            <tr>
                                <td class="time">{when::when(&api::s(a, "ts"))}</td>
                                <td class="mono">{api::s(a, "actor")}</td>
                                <td>{api::s(a, "operation")}</td>
                                <td class="mono">{opt(a, "object")}</td>
                                <td>{ui::pill(oc, if outcome.is_empty() { "—".into() } else { outcome })}</td>
                                <td class="dimtext">{flags}</td>
                            </tr>
                        }
                    }).collect_view().into_any())
             }}
        </section>
    }
    .into_any()
}

/// What an access is marked as, without what its outcome says already.
pub fn marks(access: &Value, outcome: &str) -> String {
    super::arr(access, "flags")
        .iter()
        .filter_map(|f| f.as_str())
        .filter(|f| *f != outcome)
        .map(crate::status::humanize)
        .collect::<Vec<_>>()
        .join(", ")
}

/// One card per footprint dimension with any values.
fn footprint_cards(fp: &Value) -> AnyView {
    const DIMS: &[(&str, &str)] = &[
        ("objects", "Tables and other data"),
        ("schemas", "Schemas"),
        ("databases", "Databases"),
        ("operations", "Operations"),
        ("query_fingerprints", "Kinds of query"),
        ("clients", "Clients"),
        ("source_hosts", "From machines"),
    ];
    let cards: Vec<AnyView> = DIMS.iter().filter_map(|(key, label)| {
        let dim = fp.get(*key).cloned().unwrap_or(Value::Null);
        let distinct = api::num(&dim, "distinct");
        if distinct == 0 { return None; }
        let top = super::arr(&dim, "top");
        Some(view! {
            <div class="card">
                <div class="row"><strong>{*label}</strong><span class="mono dimtext">{format!("{distinct} different")}</span></div>
                <dl class="fields">
                    {top.into_iter().take(6).map(|t| {
                        let v = api::s(&t, "value");
                        view! { <dt class="mono">{if v.is_empty() { "—".into() } else { v }}</dt><dd class="mono dimtext">{api::num(&t, "count").to_string()}</dd> }
                    }).collect_view()}
                </dl>
            </div>
        }.into_any())
    }).collect();
    if cards.is_empty() {
        return ui::empty("Nothing learned yet.");
    }
    view! { <div class="cardrow">{cards}</div> }.into_any()
}

fn top_list(rows: &[Value]) -> AnyView {
    if rows.is_empty() {
        return ui::empty("None.");
    }
    super::table(&["name", "times"],
        rows.iter().map(|r| view! {
            <tr><td class="mono">{api::s(r, "value")}</td><td class="mono dimtext">{api::num(r, "count").to_string()}</td></tr>
        }).collect_view().into_any())
}

fn atile(sum: &Value, key: &str, bad: bool) -> AnyView {
    let n = api::num(sum, key);
    // A count is not a verdict. Only what was refused or went wrong is worth a look.
    let cls = if bad && n > 0 { "warn" } else { "dim" };
    ui::metric(key.to_string(), n.to_string(), cls, None)
}

fn opt(v: &Value, k: &str) -> String {
    let s = api::s(v, k);
    if s.is_empty() {
        "—".into()
    } else {
        s
    }
}
