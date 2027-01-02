// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Intelligence — relationships (table + 2D graph), the embedded 3D topology map,
//! ATT&CK coverage, the environment model, and threat hunts. The relationship
//! view leads with an accessible table + the graph as an accompaniment (never
//! graph-only), per the accessibility mandate; the 3D map is a sibling tab so
//! both views of the same host↔ip↔user↔case graph live in one place.

use leptos::prelude::*;
use serde_json::Value;

use crate::route::Area;
use crate::{api, timerange, ui, Store};

const TABS: [(&str, &str); 5] = [
    ("relationships", "Relationships"),
    ("map", "3D map"),
    ("attack", "ATT&CK coverage"),
    ("environment", "What is normal"),
    ("hunts", "Threat hunts"),
];

pub fn view(store: Store) -> impl IntoView {
    let tab = move || super::known_tab(store.nav.param("tab"), &TABS, "relationships");
    let set_tab = move |t: &'static str| go_tab(store, t);
    view! {
        <div class="page">
            {ui::page_header("Intelligence", Area::Intelligence.blurb())}
            {super::tabs(&TABS, tab(), set_tab)}
            // Built once per render rather than on every query write: each tab
            // body fetches on construction, and a query write already re-renders
            // this view, so a reactive body here would fetch a second time.
            {super::tab_panel(&tab(), match tab().as_str() {
                "map" => map_tab(store),
                "attack" => attack_tab(),
                "environment" => environment_tab(store),
                "hunts" => hunts_tab(),
                _ => relationships_tab(store),
            })}
        </div>
    }
}

/// Switch tab.
///
/// Publishes quietly: a tab is not a destination, so it must not scroll to the
/// top or throw focus to `<main>` the way a navigation does — that would break
/// Arrow-key movement along the tab strip. And it carries the global range,
/// which the old bare `tab={t}` dropped: changing tab silently widened the
/// window the analyst had chosen back out.
fn go_tab(store: Store, tab: &str) {
    store.nav.set_query_quiet(timerange::carry(
        &store.nav.query.get_untracked(),
        &format!("tab={tab}"),
    ));
}

/// The query string a submitted pivot publishes: the entity, its kind and the
/// hop depth, plus whether the graph is drawn — with the global time range
/// carried through untouched.
///
/// An empty entity publishes only the tab: there is no pivot to reproduce, and
/// a `name=` in the link would promise one. The graph flag is whatever the
/// toggle read at submit time — it drives no request, so toggling it afterwards
/// stays local rather than costing a round trip to say so.
fn pivot_query(kind: &str, name: &str, depth: u32, graph: bool, current: &str) -> String {
    let name = name.trim();
    let mut pairs = vec![("tab", "relationships".to_string())];
    if !name.is_empty() {
        pairs.extend([
            ("kind", kind.to_string()),
            ("name", name.to_string()),
            ("depth", depth.to_string()),
            ("graph", if graph { "1" } else { "" }.to_string()),
        ]);
    }
    super::publish_query(&pairs, current)
}

fn relationships_tab(store: Store) -> AnyView {
    // The pivot lives in the URL. Any query write (a time-range chip, a tab) re-
    // renders this tab and rebuilds these signals from scratch, so a pivot held
    // only here was erased mid-investigation — box cleared, results gone. In the
    // URL it survives, and an attack path worth tracing is worth a link that
    // reproduces it.
    let from_url = move |k: &str| store.nav.param_untracked(k).unwrap_or_default();
    let name = RwSignal::new(from_url("name"));
    let kind = RwSignal::new(
        store
            .nav
            .param_untracked("kind")
            .unwrap_or_else(|| "host".into()),
    );
    let depth = RwSignal::new(from_url("depth").parse().unwrap_or(2u32));
    let show_graph = RwSignal::new(from_url("graph") == "1");
    let f = super::Fetch::new();

    // Submit publishes and nothing else; the re-render reads the pivot back out
    // of the URL and issues the single request below.
    let submit = move || {
        store.nav.set_query_quiet(pivot_query(
            &kind.get_untracked(),
            &name.get_untracked(),
            depth.get_untracked(),
            show_graph.get_untracked(),
            &store.nav.query.get_untracked(),
        ));
    };

    // Whatever the URL asks for: a deep link, a reload, Back/Forward, a submit.
    let entity = name.get_untracked().trim().to_string();
    if !entity.is_empty() {
        f.load(format!(
            "/api/graph/pivot?kind={}&name={}&depth={}",
            api::enc(&kind.get_untracked()),
            api::enc(&entity),
            depth.get_untracked()
        ));
    }
    view! {
        <div>
            <p class="sub">"Start from a machine, an address, a user or an investigation, and see everything it has been in contact with."</p>
            <div class="searchbar">
                <select aria-label="Kind of entity" on:change=move |ev| kind.set(event_target_value(&ev))>
                    {["host", "ip", "user", "staff", "person", "case"].into_iter().map(|k| view! { <option value=k selected=move || kind.get()==k>{crate::views::graph::kind_word(k)}</option> }).collect_view()}
                </select>
                <input type="search" class="grow" aria-label="Name or address" placeholder="Name or address" prop:value=move || name.get()
                    on:input=move |ev| name.set(event_target_value(&ev)) on:keydown=move |ev| if ev.key()=="Enter" { submit() }/>
                <select aria-label="How far to follow links" on:change=move |ev| depth.set(event_target_value(&ev).parse().unwrap_or(2))>
                    {[1u32,2,3].into_iter().map(|d| view! { <option value=d.to_string() selected=move || depth.get()==d>{if d == 1 { "1 step away".to_string() } else { format!("{d} steps away") }}</option> }).collect_view()}
                </select>
                <button class="btn primary" on:click=move |_| submit()>"Show links"</button>
                <label class="toggle"><input type="checkbox" prop:checked=move || show_graph.get() on:change=move |ev| show_graph.set(event_target_checked(&ev))/>" Draw it too"</label>
                <button class="btn ghost" on:click=move |_| go_tab(store, "map")>"Open the 3D map"</button>
            </div>
            {move || {
                if let Some(e) = f.err.get() { return super::error_state(e); }
                match f.data.get() {
                    None => ui::empty("Type a name or an address to see what it is linked to."),
                    Some(g) => view! {
                        <section class="sect"><h2>"Linked to it"</h2>{crate::views::graph::relationship_table(store, &g)}</section>
                        {show_graph.get().then(|| view! { <section class="sect"><h2>"Drawn"</h2>{crate::views::graph::graph_section(&g)}</section> })}
                    }.into_any(),
                }
            }}
        </div>
    }.into_any()
}

/// The embedded 3D entity topology (host↔ip↔user↔case), served by the backend at
/// `/map/` and shown in an iframe. Case nodes glow red as findings; clicking a
/// node posts a same-origin message that the shell turns into an entity-drawer
/// peek or a jump to the investigation (see `install_message_bridge` in
/// `lib.rs`). Never the *only* way to read relationships — the accessible
/// table lives in the Relationships tab. Follows the global time range.
fn map_tab(store: Store) -> AnyView {
    // The map reads the same time window as the rest of the console; pass it on
    // the iframe URL so a preset/absolute range scopes the graph.
    let src = move || format!("/map/{}", store.time_range.get().graph_query());
    view! {
        <div>
            <div class="row">
                <p class="sub grow">"Machines, addresses, users and investigations, and the links between them. Investigations are red. Click one to open it."</p>
                <button
                    class="btn ghost"
                    title="The same links as a table"
                    on:click=move |_| go_tab(store, "relationships")
                >
                    "Show as a table"
                </button>
            </div>
            <div class="map-embed">
                <iframe
                    class="map-frame"
                    title="3D topology"
                    src=src
                    referrerpolicy="no-referrer"
                ></iframe>
            </div>
            <p class="sub map-note">
                "The map needs a mouse. The Relationships tab has the same links as a table."
            </p>
        </div>
    }
    .into_any()
}

/// How a tactic is covered: a rule finds something only when the logs it reads arrive.
fn coverage(rules: i64, with_logs: i64, unknown: i64) -> (&'static str, String) {
    match (rules, with_logs, unknown) {
        (0, ..) => ("dim", "no rules".into()),
        (_, 0, 0) => ("warn", format!("0 of {rules}")),
        (_, 0, n) if n == rules => ("dim", format!("{rules}, logs not known")),
        (_, 0, n) => ("warn", format!("0 of {rules}, {n} not known")),
        _ => ("pass", format!("{with_logs} of {rules}")),
    }
}

fn attack_tab() -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/attack/coverage".into());
    let body = move || {
        if let Some(e) = f.err.get() {
            return super::error_state(e);
        }
        let Some(v) = f.data.get() else {
            return ui::loading("loading coverage…");
        };
        let total = v.get("rules_total").and_then(Value::as_i64).unwrap_or(0);
        let tactics = super::arr(&v, "tactics");
        let rows = tactics
            .iter()
            .map(|t| {
                let (class, words) = coverage(
                    api::num(t, "rules"),
                    api::num(t, "rules_with_logs"),
                    api::num(t, "rules_unknown"),
                );
                let pill = ui::pill(class, words);
                view! {
                    <tr>
                        <td>{crate::status::humanize(&api::s(t, "name"))}</td>
                        <td>{pill}</td>
                        <td class="num">{api::num(t, "techniques").to_string()}</td>
                    </tr>
                }
            })
            .collect_view()
            .into_any();
        let idle = super::arr(&v, "rules_without_logs");
        let meta = format!(
            "{} for {}",
            ui::count(total, "rule", "rules"),
            ui::count(tactics.len() as i64, "tactic", "tactics")
        );
        view! {
            <div class="row resultmeta"><span class="dimtext">{meta}</span></div>
            {super::table(&["what the attacker wants", "rules with logs to read", "methods covered"], rows)}
            {(!idle.is_empty()).then(|| view! {
                <section class="sect">
                    <h2>"Rules without logs"</h2>
                    <p class="sub">"Nothing these rules read has arrived in the last 30 days, so they cannot find anything. Connect a system that sends it, or leave them: they do no harm."</p>
                    {super::table(&["rule"], idle.iter().map(|r| view! {
                        <tr><td>{api::s(r, "title")}</td></tr>
                    }).collect_view().into_any())}
                </section>
            })}
        }
        .into_any()
    };
    view! {
        <div>
            <p class="sub">"What attackers try to do, by the industry's own list (MITRE ATT&CK), and how much of it garmr has rules for. Where there are no rules, or no logs for them to read, garmr sees nothing. "</p>
            {body}
        </div>
    }
    .into_any()
}

fn environment_tab(store: Store) -> AnyView {
    let facts = super::Fetch::new();
    let cands = super::Fetch::new();
    facts.load("/api/env/facts".into());
    cands.load("/api/env/candidates".into());
    view! {
        <div>
            <p class="sub">"What garmr has learned about your systems, such as who signs in where. What is new has to wait and be approved, so that an attacker cannot teach garmr that an attack is normal."</p>
            {move || store.caps.get().and_then(|c| { let fs = c.feature("environment_model"); (fs.state != "healthy").then(|| ui::banner(fs.class(), fs.reason.clone().unwrap_or_default())) })}
            <section class="sect"><h2>"Approved"</h2>
                {facts.framed("facts", "Nothing approved yet.", env_table)}
            </section>
            <section class="sect"><h2>"Waiting"</h2>
                {cands.framed("candidates", "Nothing is waiting.", env_table)}
            </section>
        </div>
    }.into_any()
}

fn env_table(rows: Vec<Value>) -> AnyView {
    super::table(
        &["about", "what", "value", "state"],
        rows.into_iter()
            .map(|r| {
                let state = api::s(&r, "state");
                let cls = if state == "trusted" { "pass" } else { "dim" };
                let ent = {
                    let k = r
                        .get("entity")
                        .map(|e| api::s(e, "kind"))
                        .unwrap_or_default();
                    let i = r.get("entity").map(|e| api::s(e, "id")).unwrap_or_default();
                    if k.is_empty() {
                        i
                    } else {
                        format!("{k}:{i}")
                    }
                };
                view! {
                    <tr>
                        <td class="mono">{api::clean(&ent)}</td>
                        <td>{crate::status::humanize(&api::s(&r, "attribute"))}</td>
                        <td class="mono">{api::clean(&api::s(&r, "value"))}</td>
                        <td>{ui::pill(cls, if state.is_empty() { "—".into() } else { crate::status::humanize(&state) })}</td>
                    </tr>
                }
            })
            .collect_view()
            .into_any(),
    )
}

fn hunts_tab() -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/hunts".into());
    view! {
        <div>
            <p class="sub">"A hunt looks for one thing, such as somebody sending data out over DNS. garmr's model searches the logs for it and says what it found."</p>
            {f.framed("hunts", "No hunts yet. Start one on the server with garmr hunt, or let garmr run them by the clock.", |rows| {
                super::table(&["looked for", "outcome", "findings", "cost", "ID"],
                    rows.into_iter().map(|r| view! {
                        <tr>
                            <td>{api::clean(&api::s(&r, "hypothesis"))}</td>
                            <td>{ui::pill(crate::status::outcome_class(&api::s(&r, "outcome")), crate::status::humanize(&api::s(&r, "outcome")))}</td>
                            <td class="num">{api::num(&r, "findings").to_string()}</td>
                            <td class="num">{format!("${:.2}", r.get("cost_usd").and_then(Value::as_f64).unwrap_or(0.0))}</td>
                            <td class="mono dimtext">{api::short(&r, "id")}</td>
                        </tr>
                    }).collect_view().into_any())
            })}
        </div>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tactic_is_covered_only_when_logs_arrive() {
        assert_eq!(coverage(0, 0, 0).0, "dim");
        assert_eq!(coverage(4, 0, 0), ("warn", "0 of 4".into()));
        assert_eq!(coverage(4, 3, 0), ("pass", "3 of 4".into()));
        assert_eq!(coverage(4, 0, 4).0, "dim");
        assert_eq!(coverage(4, 0, 1).0, "warn");
    }
    use crate::route::param_of;
    use crate::TimeRange;

    /// The bug: the pivot lived only in view-local signals, so one click on a
    /// time-range chip cleared the entity box and dropped the results table —
    /// mid-investigation, with no way back but retyping.
    #[test]
    fn a_submitted_pivot_is_carried_by_the_url() {
        let q = pivot_query("ip", "10.0.0.7", 3, false, "tab=relationships&t=24h");
        assert_eq!(param_of(&q, "kind"), Some("ip".into()));
        assert_eq!(param_of(&q, "name"), Some("10.0.0.7".into()));
        assert_eq!(param_of(&q, "depth"), Some("3".into()));
        assert_eq!(param_of(&q, "tab"), Some("relationships".into()));
        // …and the window the analyst chose comes along.
        assert_eq!(timerange::read_param(&q), Some(TimeRange::Last(24)));
    }

    /// Switching tab used to publish a bare `tab=…`, which dropped the range.
    #[test]
    fn switching_tab_keeps_the_chosen_range() {
        let q = timerange::carry("tab=relationships&name=pve&t=72h", "tab=map");
        assert_eq!(timerange::read_param(&q), Some(TimeRange::Last(72)));
        assert_eq!(param_of(&q, "tab"), Some("map".into()));
        // The pivot does not follow you to another tab.
        assert_eq!(param_of(&q, "name"), None);
    }

    /// Nothing to pivot on means nothing to promise: no `name=` in the link.
    #[test]
    fn an_empty_pivot_publishes_only_the_tab() {
        for entity in ["", "   "] {
            let q = pivot_query("host", entity, 2, false, "t=24h");
            assert_eq!(param_of(&q, "name"), None, "{entity:?} published a name");
            assert_eq!(param_of(&q, "kind"), None);
            assert_eq!(param_of(&q, "tab"), Some("relationships".into()));
            assert_eq!(timerange::read_param(&q), Some(TimeRange::Last(24)));
        }
    }

    /// The graph is a display choice, so it rides along only when it is on —
    /// an absent `graph=` is the off state, not a missing one.
    #[test]
    fn the_graph_toggle_rides_along_only_when_on() {
        let on = pivot_query("host", "pve", 2, true, "");
        assert_eq!(param_of(&on, "graph"), Some("1".into()));
        let off = pivot_query("host", "pve", 2, false, "");
        assert_eq!(param_of(&off, "graph"), None);
    }

    /// Entity ids are arbitrary — a Windows account, a path-like case id — and
    /// must round-trip exactly, or a shared link pivots on something else.
    #[test]
    fn awkward_entity_ids_survive_the_url() {
        for raw in [
            "domain\\user",
            "a/b",
            "host with spaces",
            "user@example.com",
            "unicode-ÅÄÖ",
            "q?x=1&y=2",
        ] {
            let q = pivot_query("user", raw, 2, false, "t=24h");
            assert_eq!(
                param_of(&q, "name").as_deref(),
                Some(raw),
                "{raw} did not round-trip"
            );
            // …and cannot smuggle in or clobber another parameter.
            assert_eq!(param_of(&q, "tab"), Some("relationships".into()));
            assert_eq!(param_of(&q, "depth"), Some("2".into()));
            assert_eq!(timerange::read_param(&q), Some(TimeRange::Last(24)));
        }
    }
}
