// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The shared entity renderer — a host, IP, user, staff member or data subject
//! as one page: volume tiles, the cases it triggered (institutional memory), and
//! recent events. Used by the Users and Applications detail pages, the universal
//! entity drawer, and the `/entity/:kind/:name` deep link.

use leptos::prelude::*;
use serde_json::Value;

use crate::route::View;
use crate::{api, status, ui, when, Store};

/// The `/entity/:kind/:name` deep-link page: fetch + render + a relationship
/// pivot. A useful not-found / access-denied state on failure.
pub fn deep_link_view(store: Store, kind: String, name: String) -> impl IntoView {
    let f = super::Fetch::new();
    f.load(format!(
        "/api/entity/{}/{}",
        api::enc(&kind),
        api::enc(&name)
    ));
    let (k, n) = (kind.clone(), name.clone());
    view! {
        {ui::page_header(name.clone(), "")}
        {move || {
            if let Some(e) = f.err.get() {
                return super::error_state(e);
            }
            match f.data.get() {
                None => ui::loading("resolving entity…"),
                Some(p) => entity_page(store, &k, &n, &p).into_any(),
            }
        }}
    }
}

/// Render an entity page body. `page` is an `/api/entity/*` response. The name is
/// shown by the caller's page header, so it is not repeated here.
pub fn entity_page(store: Store, kind: &str, _name: &str, page: &Value) -> AnyView {
    let cases = super::arr(page, "cases");
    let recent = super::arr(page, "recent_events");

    let mut tiles: Vec<(String, f64)> = match kind {
        "host" => vec![
            ("events, all time".into(), count(page, &["events_total"])),
            ("events, last 24 h".into(), count(page, &["events_24h"])),
        ],
        "ip" => vec![("events".into(), count(page, &["sightings", "n"]))],
        _ => vec![("events".into(), count(page, &["activity", "n"]))],
    };
    // What is closed is history. Counted among the open ones it says that something
    // still waits.
    let n_cases = cases
        .iter()
        .filter(|c| api::s(c, "state") != "closed")
        .count() as f64;
    tiles.push(("open investigations".into(), n_cases));
    let cases_cls = if n_cases > 0.0 { "warn" } else { "pass" };

    view! {
        <div class="tiles">
            {tiles.into_iter().map(|(k, v)| {
                let cls = if k == "open investigations" { cases_cls } else { "dim" };
                ui::metric(k, (v as i64).to_string(), cls, None)
            }).collect_view()}
        </div>

        <section class="sect">
            <h2>{format!("Investigations ({})", cases.len())}{ui::help_tip("Open and closed ones, so you can see whether this has come up before and how it ended.")}</h2>
            {if cases.is_empty() {
                ui::empty("No investigation has been about this.")
            } else {
                super::table(&["what happened", "state", "events", "updated"],
                    cases.into_iter().map(|c| {
                        let id = api::s(&c, "id");
                        let idc = id.clone();
                        let st = api::s(&c, "state");
                        let rule = crate::event::case_name(&c);
                        view! {
                            <tr class="rowlink" on:click=move |_| store.nav.go(View::Investigation(idc.clone()))>
                                <td>
                                    <ui::ViewLink view=View::Investigation(id) class="rowtarget">
                                        {rule}
                                    </ui::ViewLink>
                                </td>
                                <td>{ui::state_badge(&st)}</td>
                                <td class="num">{api::num(&c, "event_count").to_string()}</td>
                                <td class="time">{when::when(&api::s(&c, "updated_at"))}</td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
        </section>

        <section class="sect">
            <h2>{format!("Recent events ({})", recent.len())}{ui::help_tip("The latest ones only. Search the Audit Explorer for the rest.")}</h2>
            {if recent.is_empty() {
                ui::empty("No recent events.")
            } else {
                let table = super::table(&["time", "program", "severity", "message"],
                    recent.into_iter().map(|e| {
                        let sev = api::s(&e, "severity");
                        let sc = status::severity_class(&sev);
                        let whole = api::s(&e, "message");
                        let line = crate::event::line(&whole);
                        // What the line leaves out is one press away.
                        let said = if !crate::event::line_hides(&whole) {
                            api::clean(&line).into_any()
                        } else {
                            view! {
                                <details>
                                    <summary>{api::clean(&line)}</summary>
                                    <code class="mono">{api::clean(&whole)}</code>
                                </details>
                            }.into_any()
                        };
                        view! {
                            <tr>
                                <td class="time">{when::when_exact(&api::s(&e, "event_ts"))}</td>
                                <td class="prog">{api::s(&e, "service")}</td>
                                <td class=format!("sev {sc}")>{sev}</td>
                                <td class="msg">{said}</td>
                            </tr>
                        }
                    }).collect_view().into_any());
                view! { <div class="events">{table}</div> }.into_any()
            }}
        </section>
    }
    .into_any()
}

/// Read a count that may be a JSON int or a stringly int, at a nested path.
pub fn count(v: &Value, path: &[&str]) -> f64 {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| cur.as_i64().map(|n| n as f64))
        .unwrap_or(0.0)
}
