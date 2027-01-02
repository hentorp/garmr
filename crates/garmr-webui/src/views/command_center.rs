// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Command Center — what needs attention now. Not a wall of cards: a single
//! prioritised feed (critical cases, high-risk subjects, source failures, audit
//! integrity, garmr's own problems), each item linking to where you act, above a
//! compact health strip. Ten cases from one rule look alike until they say who and
//! where, so every row does, and the worst stand first.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use leptos::prelude::*;
use serde_json::Value;

use crate::route::{Area, View};
use crate::srcstate::{self, AuditIntegrity, SourceState};
use crate::{api, event, status, ui, when, Store};

/// How often the board refetches while it is visible. One constant, one place —
/// a monitoring console's poll rate should be obvious and trivial to change.
const REFRESH_SECS: u32 = 30;

/// Data older than this stops counting as current and the board says "stale"
/// instead of presenting it as the situation right now. Deliberately a little
/// over twice [`REFRESH_SECS`], so one missed poll is tolerated but a source
/// that has genuinely stopped answering is called out.
const FRESHNESS_BUDGET_SECS: u64 = 90;

/// How many investigations the board lists before it points to the queue. The
/// board is for the next thing to do, and a screenful of cases would push a source
/// that has gone quiet out of sight.
const CASES_SHOWN: usize = 8;

/// Schedule the next automatic refresh, then reschedule itself.
///
/// A self-rescheduling timeout rather than an `Interval` for two reasons: the
/// chain simply stops when `alive` goes false (no handle to keep `Send`-alive
/// across `on_cleanup`), and a poll is never queued behind one that is still in
/// flight. The tab-visibility check is what pauses polling in a background tab —
/// a hidden console must not keep querying the SOC API.
fn schedule_poll<F: Fn() + Clone + 'static>(
    alive: Arc<AtomicBool>,
    tick: RwSignal<u32>,
    reload: F,
) {
    gloo_timers::callback::Timeout::new(REFRESH_SECS * 1000, move || {
        // A plain atomic, NOT a signal: when the view unmounts its signals are
        // disposed, and reading a disposed signal panics the wasm module. The
        // liveness flag has to outlive the reactive graph, and it must be checked
        // before anything reactive is touched.
        if !alive.load(Ordering::Relaxed) {
            return; // unmounted: stop the chain, touch nothing reactive
        }
        let hidden = web_sys::window()
            .and_then(|w| w.document())
            .map(|d| d.hidden())
            .unwrap_or(false);
        if !hidden {
            reload();
            tick.update(|t| *t += 1);
        }
        schedule_poll(alive.clone(), tick, reload.clone());
    })
    .forget();
}

/// One attention item: a ranked, actionable signal.
struct Attn {
    rank: u8, // 0 = highest
    sev: &'static str,
    /// The word on the badge: how bad a case is, or what kind of thing this is.
    mark: String,
    title: String,
    /// Who and where. Empty when the title says it.
    place: String,
    why: String,
    /// When it happened, as the server wrote it. Empty: not a moment.
    at: String,
    is_case: bool,
    go: View,
    /// The tab to open there, as a query string. Empty: whatever the page opens on.
    tab: &'static str,
}

pub fn view(store: Store) -> impl IntoView {
    let cases = super::Fetch::new();
    let risk = super::Fetch::new();
    let ingest = super::Fetch::new();
    let audit = super::Fetch::new();
    let operations = super::Fetch::new();
    let reports = super::Fetch::new();
    let reload = move || {
        cases.load("/api/cases?state=open".into());
        risk.load("/api/risk".into());
        ingest.load("/api/ingest/health".into());
        audit.load("/api/audit/status".into());
        operations.load("/api/operations".into());
        reports.load("/api/reports".into());
    };
    reload();

    // Every source that must answer before the board may draw a conclusion, in
    // the order they are reported to the operator.
    let sources = move || {
        [
            ("cases", cases.state(FRESHNESS_BUDGET_SECS)),
            ("risk", risk.state(FRESHNESS_BUDGET_SECS)),
            ("ingest health", ingest.state(FRESHNESS_BUDGET_SECS)),
            ("audit integrity", audit.state(FRESHNESS_BUDGET_SECS)),
            (
                "garmr's own health",
                operations.state(FRESHNESS_BUDGET_SECS),
            ),
            (
                "reports to authorities",
                reports.state(FRESHNESS_BUDGET_SECS),
            ),
        ]
    };

    // Any request in flight — drives the visible progress on manual Refresh.
    let busy = move || {
        [cases, risk, ingest, audit, operations, reports]
            .iter()
            .any(|f| f.loading.get())
    };

    // A tick that advances on every automatic refresh, so time-derived reads
    // ("last updated", the staleness budget) re-render without each of them
    // having to own a timer.
    let tick = RwSignal::new(0u32);

    // Controlled automatic refresh, stopped when the view unmounts — otherwise
    // navigating away leaves a timer hammering the SOC API for the rest of the
    // session. `Fetch::load` already carries a generation guard, so overlapping
    // polls resolve to the newest and a slow response can never overwrite a
    // newer one.
    let alive = Arc::new(AtomicBool::new(true));
    let unmounted = alive.clone();
    on_cleanup(move || unmounted.store(false, Ordering::Relaxed));
    schedule_poll(alive, tick, reload);

    // Recompute the ranked feed whenever any source updates.
    let feed = move || {
        let mut items: Vec<Attn> = Vec::new();

        // What garmr has found wrong with itself. Above the cases: a garmr that
        // takes nothing in opens no more of them.
        for p in operations.rows("problems") {
            let critical = api::s(&p, "severity") == "critical";
            items.push(Attn {
                rank: if critical { 0 } else { 5 },
                sev: if critical { "bad" } else { "warn" },
                mark: "garmr itself".into(),
                title: api::s(&p, "title"),
                place: String::new(),
                why: format!("{} {}", api::s(&p, "detail"), api::s(&p, "action")),
                at: api::s(&p, "since"),
                is_case: false,
                go: Area::System.home(),
                tab: "tab=health",
            });
        }

        // What an authority must be told, and by when.
        for r in reports.rows("reports") {
            let Some(next) = r.get("next").filter(|n| !n.is_null()) else {
                continue;
            };
            let overdue = next.get("overdue").and_then(Value::as_bool) == Some(true);
            let duty = r
                .get("template")
                .map(|t| api::s(t, "title"))
                .unwrap_or_default();
            items.push(Attn {
                rank: if overdue { 0 } else { 3 },
                sev: if overdue { "bad" } else { "warn" },
                mark: "Report".into(),
                title: format!("{}, {}", api::s(next, "title"), super::report::due(next)),
                place: String::new(),
                why: duty,
                at: String::new(),
                is_case: false,
                go: View::Investigation(api::s(&r, "case_id")),
                tab: "",
            });
        }

        // Cases that wait for a person.
        for c in cases.rows("cases") {
            let escalated = match api::s(&c, "state").as_str() {
                "escalated" => true,
                "needs_human" => false,
                _ => continue,
            };
            let trig = c.get("trigger").cloned().unwrap_or(Value::Null);
            let level = api::s(&trig, "level");
            // What garmr escalated is urgent whatever the rule said of itself.
            let sev = match status::severity_class(&level) {
                "bad" => "bad",
                _ if escalated => "bad",
                _ => "warn",
            };
            let owner = api::s(&c, "assignee");
            let taken = if owner.is_empty() {
                "Nobody has taken it".to_string()
            } else {
                format!("{owner} has it")
            };
            items.push(Attn {
                rank: case_rank(&level, escalated),
                sev,
                mark: status::humanize(&level),
                title: event::rule_name(&trig),
                place: trig.get("event").map(event::who_where).unwrap_or_default(),
                why: if escalated {
                    format!("garmr judged it serious. {taken}")
                } else {
                    taken
                },
                at: api::s(&c, "opened_at"),
                is_case: true,
                go: View::Investigation(api::s(&c, "id")),
                tab: "",
            });
        }

        // Risk subjects over budget.
        for r in risk.rows("risk") {
            if r.get("over_threshold")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                let host = api::s(&r, "host");
                let kind = api::s(&r, "kind");
                let score = r.get("score").and_then(Value::as_f64).unwrap_or(0.0);
                let go = if kind == "staff" || kind == "user" {
                    View::User(host.clone())
                } else {
                    View::Application(host.clone())
                };
                items.push(Attn {
                    rank: 3,
                    sev: "bad",
                    mark: "Risk".into(),
                    title: host,
                    place: String::new(),
                    why: format!("Many small signs add up: risk score {score:.0}, over the limit"),
                    at: String::new(),
                    is_case: false,
                    go,
                    tab: "",
                });
            }
        }

        // Silent / stale sources.
        for s in ingest.rows("sources") {
            let stale = api::num(&s, "staleness_secs");
            if stale > 3600 {
                items.push(Attn {
                    rank: 5,
                    sev: "warn",
                    mark: "Quiet source".into(),
                    title: api::s(&s, "source"),
                    place: String::new(),
                    why: format!("Nothing received for {}", super::data_sources::span(stale)),
                    at: String::new(),
                    is_case: false,
                    go: Area::DataSources.home(),
                    tab: "",
                });
            }
        }

        // Audit integrity.
        {
            let st = audit.state(FRESHNESS_BUDGET_SECS);
            let d = audit.data.get();
            let enabled = d
                .as_ref()
                .and_then(|a| a.get("enabled").and_then(Value::as_bool));
            let ok = d
                .as_ref()
                .and_then(|a| a.get("ok").and_then(Value::as_bool));
            // Only a real, fresh verification failure becomes an attention row.
            // "We could not check" is not silence — it surfaces in the degraded
            // banner instead, so the two are never conflated.
            if srcstate::audit_integrity(st, enabled, ok) == AuditIntegrity::Failed {
                items.push(Attn {
                    rank: 0,
                    sev: "bad",
                    mark: "Audit ledger".into(),
                    title: "The audit ledger does not verify".into(),
                    place: String::new(),
                    why: "Records are missing or have been changed".into(),
                    at: String::new(),
                    is_case: false,
                    go: Area::System.home(),
                    tab: "tab=audit",
                });
            }
        }

        // What the operator has chosen to leave off is no news: each page says it
        // about itself, and a row here every day would teach people not to read.

        items.sort_by_key(|a| a.rank);
        items
    };

    // Health strip metrics.
    let health = move || {
        let cs = cases.rows("cases");
        let open = cs
            .iter()
            .filter(|c| {
                let s = api::s(c, "state");
                s != "closed" && s != "triaged"
            })
            .count();
        let needs = cs
            .iter()
            .filter(|c| api::s(c, "state") == "needs_human")
            .count();
        let over = risk
            .rows("risk")
            .iter()
            .filter(|r| {
                r.get("over_threshold")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .count();
        let stale = ingest
            .rows("sources")
            .iter()
            .filter(|s| api::num(s, "staleness_secs") > 3600)
            .count();
        (open, needs, over, stale)
    };

    // Audit integrity as an honest three-valued answer. The old board did
    // `…get("ok").unwrap_or(true)`, so an absent or failed response rendered as
    // a green "verified" — the single most dangerous thing this console could
    // say. Now anything short of a fresh response that explicitly says `ok` is
    // reported as Unknown.
    let audit_state = move || {
        let st = audit.state(FRESHNESS_BUDGET_SECS);
        let d = audit.data.get();
        let enabled = d
            .as_ref()
            .and_then(|a| a.get("enabled").and_then(Value::as_bool));
        let ok = d
            .as_ref()
            .and_then(|a| a.get("ok").and_then(Value::as_bool));
        srcstate::audit_integrity(st, enabled, ok)
    };

    view! {
        <div class="page board">
            <div class="page-header row">
                <h1 class="grow">"Command Center"</h1>
                <div class="stamp">
                    {move || {
                        // Reading `tick` keeps this label live between fetches.
                        tick.get();
                        let newest = [cases, risk, ingest, audit, operations, reports]
                            .iter()
                            .filter_map(|f| f.fetched_at.get())
                            .fold(None::<f64>, |acc, t| Some(acc.map_or(t, |a: f64| a.max(t))));
                        match newest {
                            Some(t) => format!("Updated {}", when::ms_inside(t as i64, when::Precision::Second)),
                            None => "Not yet updated".to_string(),
                        }
                    }}
                    <div>{format!("Refreshes every {REFRESH_SECS} seconds")}</div>
                </div>
                <button class="btn ghost" on:click=move |_| reload()
                    aria-label="Refresh the board now">
                    {move || ui::refresh_label(if busy() { "Refreshing…" } else { "Refresh" })}
                </button>
            </div>

            // The board opens with its conclusion: how many things need a person.
            {move || {
                let items = feed();
                let count = |sev: &str| items.iter().filter(|a| a.sev == sev).count();
                let states: Vec<SourceState> = sources().iter().map(|(_, s)| *s).collect();
                let (lamp, says) = srcstate::headline(&states, count("bad"), count("warn"));
                view! {
                    <p class="headline" role="status">
                        <span class=format!("lamp {lamp}") aria-hidden="true"></span>{says}
                    </p>
                }
            }}

            // Partial failures must be prominent, not a silent gap in a tile.
            {move || {
                let all = sources();
                let d = srcstate::degraded(&all);
                if d.is_empty() {
                    return ().into_any();
                }
                let (n, of) = (d.len(), all.len());
                view! {
                    <div class="banner warn" role="status">
                        <strong>{format!("{n} of {of} sources are not current. \
                            The figures below are incomplete and must not be read as all clear.")}</strong>
                        <ul>
                            {d.into_iter().map(|(name, st)| view! {
                                <li>
                                    <strong>{name}</strong>": "{st.label()}
                                    ". To fix it: "{st.recovery()}"."
                                </li>
                            }).collect_view()}
                        </ul>
                    </div>
                }.into_any()
            }}

            <div class="tiles">
                {move || {
                    let (open, needs, over, stale) = health();
                    let cs = cases.state(FRESHNESS_BUDGET_SECS);
                    let rs = risk.state(FRESHNESS_BUDGET_SECS);
                    let is = ingest.state(FRESHNESS_BUDGET_SECS);
                    let ai = audit_state();
                    // Each tile is bound to the state of the source that produced
                    // it: a source that is not fresh renders "Unknown" in a
                    // neutral tone, never a `0` in green. An operator must not be
                    // able to read reassurance out of a request that failed.
                    view! {
                        {ui::metric("open investigations",
                            srcstate::metric_value(cs, open as i64).text(),
                            srcstate::metric_tone(cs, needs as i64, "warn"), {
                            Some(Box::new(move || store.nav.go(View::Investigations)) as Box<dyn Fn()>)
                        })}
                        {ui::metric("need a person",
                            srcstate::metric_value(cs, needs as i64).text(),
                            srcstate::metric_tone(cs, needs as i64, "bad"),
                            Some(Box::new(move || store.nav.go_query(View::Investigations, "state=needs_human")) as Box<dyn Fn()>))}
                        {ui::metric("over the risk limit",
                            srcstate::metric_value(rs, over as i64).text(),
                            srcstate::metric_tone(rs, over as i64, "bad"),
                            Some(Box::new(move || store.nav.go(Area::Users.home())) as Box<dyn Fn()>))}
                        {ui::metric("quiet sources",
                            srcstate::metric_value(is, stale as i64).text(),
                            srcstate::metric_tone(is, stale as i64, "warn"),
                            Some(Box::new(move || store.nav.go(Area::DataSources.home())) as Box<dyn Fn()>))}
                        {ui::metric("audit ledger", ai.text(), ai.tone(),
                            Some(Box::new(move || store.nav.go(Area::System.home())) as Box<dyn Fn()>))}
                    }
                }}
            </div>

            <section class="sect">
                <h2>"Needs attention"
                    <ui::InfoPopover heading="How to read this board"
                        body="Everything that waits for a person, the most urgent first. Click a row to go to where you deal with it. The figures above count the same things: investigations, people and machines over the risk limit, sources that have stopped sending, and whether garmr's own audit ledger is intact."/>
                </h2>
                {move || {
                    let items = feed();
                    if items.is_empty() {
                        let states: Vec<SourceState> =
                            sources().iter().map(|(_, s)| *s).collect();

                        // "All clear" is a positive claim about the whole estate,
                        // so it requires every source to have answered and be
                        // current. An empty feed on its own proves nothing — it
                        // is exactly what four failed requests also produce.
                        if srcstate::all_clear_permitted(&states, true) {
                            return view! {
                                <div class="state empty allclear">
                                    <span class="state-glyph" aria-hidden="true"><span class="lamp pass"></span></span>
                                    <span>"No investigation waits for anybody, nobody is over the risk limit, and every source is sending."</span>
                                </div>
                            }.into_any();
                        }
                        if srcstate::any_loading(&states) {
                            return ui::loading("Assessing the board…");
                        }
                        // Sources answered but not all of them usefully: say so
                        // plainly instead of implying quiet.
                        return view! {
                            <div class="state partial" role="status">
                                <span class="state-glyph" aria-hidden="true"><span class="lamp warn"></span></span>
                                <span>"Nothing found, but garmr could not check everything: \
                                    see the notice above. This does not mean all is well."</span>
                            </div>
                        }.into_any();
                    }
                    let waiting = items.iter().filter(|a| a.is_case).count();
                    let (mut shown, mut rest) = (0, Vec::new());
                    for a in items {
                        shown += usize::from(a.is_case);
                        if !a.is_case || shown <= CASES_SHOWN {
                            rest.push(a);
                        }
                    }
                    view! {
                        <div class="attn-list">
                            {rest.into_iter().map(|a| attn_row(store, a)).collect_view()}
                            {(waiting > CASES_SHOWN).then(|| view! {
                                <button class="attn more" on:click=move |_| store.nav.go_query(View::Investigations, "order=severity")>
                                    {format!("All {waiting} investigations that wait")}
                                </button>
                            })}
                        </div>
                    }.into_any()
                }}
            </section>
        </div>
    }
}

/// One row of the board. All of it is the button.
fn attn_row(store: Store, a: Attn) -> AnyView {
    let (go, tab) = (a.go, a.tab);
    view! {
        <button class="attn" on:click=move |_| store.nav.go_query(go.clone(), tab)>
            <span class="attn-mark">{ui::pill(a.sev, a.mark)}</span>
            <span>
                <span class="attn-title">{api::clean(&a.title)}</span>
                {(!a.place.is_empty()).then(|| view! { <span class="attn-place">{a.place}</span> })}
            </span>
            <span class="attn-why">{api::clean(&a.why)}</span>
            <span class="attn-at">{(!a.at.is_empty()).then(|| when::when(&a.at))}</span>
        </button>
    }
    .into_any()
}

/// Where a case stands on the board. What garmr judged serious itself stands with
/// the critical ones; a medium case waits below everything urgent.
fn case_rank(level: &str, escalated: bool) -> u8 {
    match level {
        "critical" => 1,
        _ if escalated => 1,
        "high" => 2,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every case used to rank the same, so a brute force that got in could stand
    /// below ten lookups outside working hours.
    #[test]
    fn the_worst_case_stands_first() {
        assert!(case_rank("critical", false) < case_rank("high", false));
        assert!(case_rank("high", false) < case_rank("medium", false));
        assert_eq!(case_rank("medium", true), case_rank("critical", false));
    }
}
