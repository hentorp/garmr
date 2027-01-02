// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Investigations — the canonical home for security cases. The queue (list) and
//! an evidence-driven detail that keeps **agent prediction** and **analyst
//! decision** visually and conceptually separate, links every claim to its
//! evidence, and lets the analyst record a decision (audited).
//!
//! The queue is a two-analyst work surface: lanes by state, and filters by owner
//! and tag, all applied server-side and kept in the URL so a lane is a shareable
//! link. Each row says what happened, to whom and where; a case nobody took in
//! time says so, and sorts to the top. The detail puts the decision beside the
//! evidence, and adds owner, tags, links and notes, every write analyst-gated and
//! audited by the server.
//!
//! "Case" is the word of the API and the code; on screen it is an investigation.

use leptos::prelude::*;
use serde_json::{json, Value};

use crate::route::{Area, View};
use crate::{api, event, status, ui, when, Store, TimeRange};

// ---- queue ----------------------------------------------------------------

/// The lanes of the queue: what the URL says, and the chip that says it. No state
/// in the URL is the work that is left; a closed case is asked for by name.
const LANES: [(&str, &str); 7] = [
    ("", "open"),
    ("needs_human", "needs a person"),
    ("escalated", "escalated"),
    ("investigating", "investigating"),
    ("triaged", "triaged"),
    ("closed", "closed"),
    ("all", "all"),
];

/// The orders the queue can be read in: what the API calls it, and what the menu
/// does. Newest first is the API's own default and needs no parameter.
const ORDERS: [(&str, &str); 3] = [
    ("", "Newest first"),
    ("severity", "Most severe first"),
    ("suggested", "Most unusual first"),
];

/// Build the queue request from the server-side filters. Empty values are
/// omitted; `"(unassigned)"` is the API's name for the unowned lane.
fn cases_url(state: &str, assignee: &str, tag: &str, order: &str) -> String {
    let state = match state {
        "" => "open",
        "all" => "",
        named => named,
    };
    let mut q = Vec::new();
    for (k, v) in [
        ("state", state),
        ("assignee", assignee),
        ("tag", tag),
        ("order", order),
    ] {
        if !v.is_empty() {
            q.push(format!("{k}={}", api::enc(v)));
        }
    }
    if q.is_empty() {
        "/api/cases".into()
    } else {
        format!("/api/cases?{}", q.join("&"))
    }
}

/// Did either SLA clock breach?
fn sla_breached(c: &Value) -> bool {
    c.get("sla")
        .map(|s| {
            s.get("ack_breached")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || s.get("resolve_breached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

const NOT_TAKEN: &str = "not taken in time";

/// What to say about a case's deadlines: nothing while they hold. Which of the two
/// ran out decides what to do about it, so they are told apart in words.
fn overdue(sla: &Value) -> Option<&'static str> {
    let breached = |k: &str| sla.get(k).and_then(Value::as_bool).unwrap_or(false);
    match (breached("ack_breached"), breached("resolve_breached")) {
        (_, true) => Some("decision overdue"),
        (true, false) => Some(NOT_TAKEN),
        (false, false) => None,
    }
}

/// A tag as it is read. garmr tags a case itself when a deadline passes, and that
/// stays on it when the case is closed.
fn tag_words(tag: &str) -> String {
    match tag {
        "sla:ack" => "was not taken in time".into(),
        "sla:resolve" => "was not decided in time".into(),
        other => other.into(),
    }
}

/// Breached cases first, otherwise in the order the server returned. A breached
/// clock is the queue's loudest fact — it must not sit below the fold because the
/// case is old.
fn breached_first(mut rows: Vec<Value>) -> Vec<Value> {
    // Stable sort on "not breached", so breached rows float without reordering
    // anything else.
    rows.sort_by_key(|c| !sla_breached(c));
    rows
}

pub fn list_view(store: Store) -> impl IntoView {
    let f = super::Fetch::new();
    // Who am I? Drives the "mine" lane; on an open-loopback deployment there is
    // no signed-in user and the chip simply does not render.
    let whoami = super::Fetch::new();
    whoami.load("/auth/status".into());

    // All filters live in the URL (`?state=needs_human&assignee=alice&tag=x&q=sshd`),
    // so a filtered queue is a shareable link and survives a refresh. Publishing
    // every pair together is what keeps them from wiping each other. The
    // state/assignee/tag filters are applied server-side (one request per lane);
    // only the free-text filter narrows client-side over the fetched rows.
    let state_filter = move || store.nav.param("state").unwrap_or_default();
    let assignee_filter = move || store.nav.param("assignee").unwrap_or_default();
    let tag_filter = move || store.nav.param("tag").unwrap_or_default();
    let order = move || store.nav.param("order").unwrap_or_default();
    let text = RwSignal::new(store.nav.param_untracked("q").unwrap_or_default());
    let tag_input = RwSignal::new(store.nav.param_untracked("tag").unwrap_or_default());

    // Refetch when — and only when — a server-side filter changes. The memo
    // fences off `q` commits: they rewrite the same query signal, and without
    // it every text commit would refetch a list it is about to filter locally.
    let request =
        Memo::new(move |_| cases_url(&state_filter(), &assignee_filter(), &tag_filter(), &order()));
    Effect::new(move |_| f.load(request.get()));
    let reload = move || f.load(request.get_untracked());

    let cur = move |k: &str| store.nav.param_untracked(k).unwrap_or_default();
    // Change some of the filters and keep the rest.
    let publish = move |changed: &[(&str, String)]| {
        let mut pairs = vec![
            ("state", cur("state")),
            ("assignee", cur("assignee")),
            ("tag", cur("tag")),
            ("order", cur("order")),
            ("q", text.get_untracked()),
        ];
        for (name, value) in &mut pairs {
            if let Some((_, new)) = changed.iter().find(|(k, _)| k == name) {
                value.clone_from(new);
            }
        }
        store.nav.record_query(super::publish_query(
            &pairs,
            &store.nav.query.get_untracked(),
        ));
    };
    let set_state = move |s: &str| publish(&[("state", s.to_string())]);
    let commit_tag = move || publish(&[("tag", tag_input.get_untracked().trim().to_lowercase())]);
    let commit_text = move || publish(&[]);

    view! {
        <div class="page">
            <div class="page-header row">
                <div class="grow">
                    <h1>"Investigations"</h1>
                    <div class="sub">{Area::Investigations.blurb()}</div>
                </div>
                <button class="btn ghost" on:click=move |_| reload()>{ui::refresh_label("Refresh")}</button>
            </div>

            // The disabled-panel convention: if the deployment reports the case
            // plane off, say what is missing instead of showing a dead queue.
            {move || store.caps.get().and_then(|caps| {
                let fs = caps.feature("cases");
                (fs.state == "disabled").then(|| ui::disabled_panel("Case management", &fs))
            })}

            <div class="lanes">
                <div class="chips" role="group" aria-label="Which investigations">
                    {LANES.into_iter().map(|(s, label)| {
                        let active = move || state_filter() == s;
                        view! {
                            <button class="chip" class:active=active aria-pressed=move || active().to_string()
                                on:click=move |_| set_state(s)>{label}</button>
                        }
                    }).collect_view()}
                </div>
                {ui::help_tip("Open is everything that is not closed. Needs a person: garmr could not decide, so somebody has to. Escalated: garmr judged it serious. Investigating: garmr is still collecting facts. Triaged: garmr has made its assessment. Closed: somebody has decided.")}
            </div>
            <div class="filterbar">
                <input type="search" class="grow" aria-label="Search the list" placeholder="Rule, person, address or machine"
                    prop:value=move || text.get()
                    on:input=move |ev| text.set(event_target_value(&ev))
                    on:change=move |_| commit_text()/>
                // "Mine" needs a signed-in identity to mean anything, so it is offered
                // only once /auth/status names one.
                {move || {
                    let me = whoami.data.get().map(|v| api::s(&v, "user")).unwrap_or_default();
                    let now = assignee_filter();
                    let mut owners = vec![(String::new(), "Any owner".to_string())];
                    if !me.is_empty() {
                        owners.push((me.clone(), "Mine".into()));
                    }
                    owners.push((UNOWNED.into(), "Not taken".into()));
                    // A link can name a colleague; keep what it says on show.
                    if !owners.iter().any(|(v, _)| *v == now) {
                        owners.push((now.clone(), format!("Owned by {now}")));
                    }
                    view! {
                        <select aria-label="Owner"
                            on:change=move |ev| publish(&[("assignee", event_target_value(&ev))])>
                            {owners.into_iter().map(|(value, label)| {
                                let chosen = value == now;
                                view! { <option value=value selected=chosen>{label}</option> }
                            }).collect_view()}
                        </select>
                    }
                }}
                <input type="search" class="tagbox" aria-label="Tag" placeholder="Tag"
                    prop:value=move || tag_input.get()
                    on:input=move |ev| tag_input.set(event_target_value(&ev))
                    on:change=move |_| commit_tag()/>
                <select aria-label="Order of the queue"
                    on:change=move |ev| publish(&[("order", event_target_value(&ev))])>
                    {ORDERS.into_iter().map(|(name, label)| view! {
                        <option value=name selected=move || order() == name>{label}</option>
                    }).collect_view()}
                </select>
            </div>

            // What the suggested order does, and how much it has to go on.
            {move || {
                let d = f.data.get()?;
                let h = d.get("rank_history")?.clone();
                let (cases, days) = (api::num(&h, "cases"), api::num(&h, "days"));
                let enough = h.get("enough").and_then(Value::as_bool).unwrap_or(false);
                Some(view! {
                    <p class="sub">{if enough {
                        format!("What is least like the {cases} investigations of the last {days} \
                            days comes first, and what you have said to expect comes last. Nothing \
                            is left out.")
                    } else {
                        format!("garmr has seen {} in the last {days} days, too few to say what is \
                            unusual here. Until then the most severe come first.",
                            ui::count(cases, "investigation", "investigations"))
                    }}</p>
                })
            }}

            {move || {
                if let Some(e) = f.err.get() {
                    return super::error_state(e);
                }
                let tq = text.get().to_lowercase();
                // Only the free-text filter is client-side; the rest was applied by
                // the server before these rows arrived.
                let rows: Vec<Value> = f.rows("cases").into_iter()
                    .filter(|c| tq.is_empty() || searchable(c).contains(&tq))
                    .collect();
                if rows.is_empty() {
                    if f.loading.get() { return ui::loading("Loading investigations…"); }
                    return ui::empty("No investigation matches. Choose another state above, or clear the filters.");
                }
                // The suggested order has already weighed the cases against each
                // other, and says why in each row.
                let ranked = rows.iter().any(|c| c.get("rank").is_some());
                let rows = if ranked { rows } else { breached_first(rows) };
                let count = rows.len() as i64;
                let mut headers = vec!["severity", "what happened"];
                if ranked { headers.push("why here"); }
                headers.extend(["state", "owner", "events", "updated", "ID"]);
                view! {
                    <div class="dimtext listcount">{ui::count(count, "investigation", "investigations")}</div>
                    <div class="queue">
                        {super::table(&headers,
                            rows.into_iter().map(|c| case_row(store, &c, ranked)).collect_view().into_any())}
                    </div>
                }.into_any()
            }}
        </div>
    }
}

/// The API's name for the lane of cases nobody owns.
const UNOWNED: &str = "(unassigned)";

/// Everything a person might type to find a case again, in lower case.
fn searchable(c: &Value) -> String {
    let trig = c.get("trigger").cloned().unwrap_or(Value::Null);
    let event = trig.get("event").cloned().unwrap_or(Value::Null);
    [
        event::rule_name(&trig),
        api::s(&trig, "rule_id"),
        event::who_where(&event),
        api::s(c, "id"),
    ]
    .join(" ")
    .to_lowercase()
}

fn case_row(store: Store, c: &Value, ranked: bool) -> impl IntoView {
    let id = api::s(c, "id");
    let trig = c.get("trigger").cloned().unwrap_or(Value::Null);
    let place = trig.get("event").map(event::who_where).unwrap_or_default();
    let owner = api::s(c, "assignee");
    let why = ranked.then(|| {
        let reasons: Vec<String> = c
            .get("rank")
            .map(|r| super::arr(r, "reasons"))
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v.as_str().map(api::clean))
            .collect();
        view! { <td class="notes c-why">{reasons.join(". ")}</td> }
    });
    // Not taken in time is said where the owner would stand; a decision that is
    // overdue belongs with the state.
    let late = c.get("sla").and_then(overdue);
    let (late_owner, late_state) = match late {
        Some(l) if l == NOT_TAKEN => (owner.is_empty().then_some("Not taken in time"), None),
        other => (None, other),
    };
    // A real link on the title: the row stays clickable for convenience, but the
    // destination is copyable, middle-clickable and reachable by keyboard.
    let (target, row_target) = (
        View::Investigation(id.clone()),
        View::Investigation(id.clone()),
    );
    view! {
        <tr class="rowlink" on:click=move |_| store.nav.go(row_target.clone())>
            <td class="c-sev">{ui::sev_badge(&api::s(&trig, "level"))}</td>
            <td class="c-what">
                <ui::ViewLink view=target class="rowtarget">{event::rule_name(&trig)}</ui::ViewLink>
                <div class="dimtext">{place}</div>
            </td>
            {why}
            <td class="c-state">
                {ui::state_badge(&api::s(c, "state"))}
                {late_state.map(|l| view! { <div class="late">{l}</div> })}
            </td>
            <td class="c-owner" class:late=late_owner.is_some() class:dimtext=owner.is_empty() && late_owner.is_none()>
                {match late_owner {
                    Some(l) => l.to_string(),
                    None if owner.is_empty() => "Not taken".into(),
                    None => owner.clone(),
                }}
            </td>
            <td class="num c-events">{api::num(c, "event_count").to_string()}</td>
            <td class="time c-at">{when::when(&api::s(c, "updated_at"))}</td>
            <td class="mono dimtext c-id">{api::short(c, "id")}</td>
        </tr>
    }
}

// ---- detail ---------------------------------------------------------------

pub fn detail_view(store: Store, id: String) -> impl IntoView {
    let detail = super::Fetch::new();
    let history = super::Fetch::new();
    let explain = super::Fetch::new();
    // The assignee picker's directory. One fetch per visit; an empty or
    // unauthorized directory degrades to free-text assignment (the open-
    // loopback dev posture, where the server accepts unknown names).
    let principals = super::Fetch::new();
    principals.load("/api/principals".into());
    // Who I am, so that taking a case is one click.
    let whoami = super::Fetch::new();
    whoami.load("/auth/status".into());
    let load = {
        let id = id.clone();
        move || {
            detail.load(format!("/api/cases/{}", api::enc(&id)));
            history.load(format!("/api/cases/{}/history", api::enc(&id)));
            explain.load(format!("/api/cases/{}/explain", api::enc(&id)));
        }
    };
    load();
    // Outside what is drawn again when the case changes, so a note added above does
    // not take along an answer half written.
    let reports = super::report::section(store, &id);
    let id_for_reload = id.clone();

    view! {
        <div class="page">
            {move || {
                if let Some(e) = detail.err.get() {
                    return super::error_state(e);
                }
                match detail.data.get() {
                    None => ui::loading("loading investigation…"),
                    Some(c) => {
                        let people = People { principals, whoami };
                        render_case(store, &id_for_reload, &c, detail, history, explain, people)
                            .into_any()
                    }
                }
            }}
            {reports}
        </div>
    }
}

/// Who can own a case, and which of them is reading.
#[derive(Clone, Copy)]
struct People {
    principals: super::Fetch,
    whoami: super::Fetch,
}

/// How far around a case to look when asked for the events around it, as
/// milliseconds before and after. A correlation is written when its window closes,
/// so what it is about lies further back.
fn window_around(at_ms: i64, correlation: bool) -> (i64, i64) {
    const HOUR: i64 = 3_600_000;
    let before = if correlation { 24 * HOUR } else { HOUR };
    (at_ms - before, at_ms + HOUR)
}

/// Open the Audit Explorer on what the same machine said around the trigger.
///
/// The window is written into the link. It used to be the last 72 hours whatever
/// the case, which showed nothing of an older one.
fn show_events_around(store: Store, event: &Value) {
    let host = api::s(event, "host");
    let (mode, by) = if host.is_empty() {
        ("text", String::new())
    } else {
        ("advanced", format!("&host={}", api::enc(&host)))
    };
    let mut q = format!("mode={mode}{by}");
    if let Some(at) = when::parse(&api::s(event, "ts")) {
        let (from, to) = window_around(at, api::s(event, "log_type") == "correlation");
        let range = TimeRange::Absolute(from, to);
        store.time_range.set(range);
        q = crate::timerange::write_param(&q, range);
    }
    store.nav.go_query(View::Audit, q);
}

fn render_case(
    store: Store,
    id: &str,
    c: &Value,
    detail: super::Fetch,
    history: super::Fetch,
    explain: super::Fetch,
    people: People,
) -> AnyView {
    let trig = c.get("trigger").cloned().unwrap_or(Value::Null);
    let event = trig.get("event").cloned().unwrap_or(Value::Null);
    let state = api::s(c, "state");
    let level = api::s(&trig, "level");
    let title = event::rule_name(&trig);
    let place = event::who_where(&event);
    let late = c.get("sla").and_then(overdue);
    let transcript = super::arr(c, "transcript");
    let around = event.clone();

    view! {
        <header class="case-head">
            <div class="row">
                {ui::sev_badge(&level)}
                {ui::state_badge(&state)}
                {late.map(|l| ui::pill("bad", l))}
            </div>
            <h1>{title.clone()}</h1>
            <p class="case-say">
                {(!place.is_empty()).then(|| view! { <strong>{place}</strong>". " })}
                {ui::count(api::num(c, "event_count"), "event", "events")}
                ". Opened "{when::text_inside(&api::s(c, "opened_at"))}
                ", last changed "{when::text_inside(&api::s(c, "updated_at"))}"."
            </p>
            <div class="row case-actions">
                <button class="btn ghost" on:click=move |_| show_events_around(store, &around)>
                    "Show events around it"
                </button>
                {super::report::document_button(
                    store,
                    "Open case file",
                    format!("/api/cases/{}/document", api::enc(id)),
                    format!("garmr-case-{}.html", api::short(c, "id")),
                )}
            </div>
        </header>

        // A follower can read everything but change nothing: say so once instead of
        // letting each control fail with a 403.
        {move || store.caps.get().and_then(|caps| (!caps.writes_enabled()).then(|| {
            ui::banner("warn", "This server is a read-only copy. Decide, take and comment on the one it follows.")
        }))}

        // What happened and what garmr makes of it, beside what you make of it. On a
        // narrow window they follow in that order.
        <div class="case-grid">
            <div>
                <section class="sect">
                    <h2>"What happened"</h2>
                    {what_happened(store, c, &trig, &event, &title)}
                </section>
                <section class="sect">
                    <h2>"garmr's assessment "<span class="ai-tag">"AI"</span></h2>
                    {agent_analysis(c, &transcript, explain)}
                </section>
            </div>
            <div>
                <section class="sect">
                    <h2>"Your decision"{ui::help_tip("This is the decision that counts, whatever garmr thinks. It is saved under your name and written to the audit ledger.")}</h2>
                    {decision_panel(store, id, &state, &level, detail, history)}
                    {known_activity_form(store, id, &event)}
                </section>
                <section class="sect">
                    <h2>"Who works on it"</h2>
                    {collab_panel(store, id, c, detail, people)}
                </section>
            </div>
        </div>

        <section class="sect">
            <h2>"Notes"</h2>
            {notes_and_steps(&transcript)}
            {note_composer(store, id, detail)}
        </section>
        {record_history(history)}
    }
    .into_any()
}

/// The event that opened the case: its message, and the values in it. Whoever and
/// whatever it names opens from here.
fn what_happened(store: Store, c: &Value, trig: &Value, event: &Value, title: &str) -> AnyView {
    let message = event::message(event, title);
    let correlation = api::s(event, "log_type") == "correlation";
    let attack: Vec<String> = super::arr(trig, "attack")
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let peek = move |kind: &'static str, name: String| {
        let (shown, asked) = (name.clone(), name);
        view! {
            <button class="linkish mono" on:click=move |_| store.peek(kind, asked.clone())>{shown}</button>
        }
        .into_any()
    };
    let words = |v: String| view! { <span>{v}</span> }.into_any();
    let mut facts: Vec<(String, AnyView)> = event::values(event)
        .into_iter()
        .map(|v| {
            let shown = match event::entity_kind(&v.key) {
                Some(kind) => peek(kind, v.value),
                None => view! { <span class="mono">{v.value}</span> }.into_any(),
            };
            (v.name, shown)
        })
        .collect();
    let host = api::s(event, "host");
    if !host.is_empty() {
        facts.push(("Machine".into(), peek("host", host)));
    }
    if !correlation {
        facts.push(("Program".into(), words(api::s(event, "service"))));
    }
    facts.push(("Time".into(), when::when_exact(&api::s(event, "ts"))));
    facts.push(("Rule".into(), {
        let id = api::s(trig, "rule_id");
        view! { <span class="mono">{id}</span> }.into_any()
    }));
    if !attack.is_empty() {
        facts.push(("ATT&CK".into(), ui::attack_tags(&attack)));
    }
    facts.push(("Investigation".into(), {
        let id = api::s(c, "id");
        view! { <span class="mono">{id}</span> }.into_any()
    }));
    view! {
        <div class="card">
            {(!message.is_empty()).then(|| view! {
                <p class="happened" class:mono=!correlation>{message}</p>
            })}
            {ui::facts(facts)}
        </div>
    }
    .into_any()
}

/// The analyst name when a transcript entry was written by a person (the server
/// stamps analyst writes `analyst:<name>`); `None` for agent/tool/system rows.
fn analyst_name(actor: &str) -> Option<&str> {
    actor.strip_prefix("analyst:").filter(|n| !n.is_empty())
}

/// What people wrote, in the open, and what garmr did, folded: the steps of a
/// machine are for the day somebody asks how it got there.
///
/// A person's words must never read as the machine's, or the other way around, so
/// the two are never in one list.
fn notes_and_steps(transcript: &[Value]) -> AnyView {
    let (notes, steps): (Vec<&Value>, Vec<&Value>) = transcript
        .iter()
        .partition(|t| analyst_name(&api::s(t, "actor")).is_some());
    let n = steps.len() as i64;
    view! {
        {(!notes.is_empty()).then(|| view! {
            <div class="timeline">{notes.into_iter().map(note_item).collect_view()}</div>
        })}
        {(n > 0).then(|| view! {
            <details class="known steps">
                <summary>{format!("What garmr has done: {}", ui::count(n, "step", "steps"))}</summary>
                <ol class="steplist">{steps.into_iter().map(step_item).collect_view()}</ol>
            </details>
        })}
    }
    .into_any()
}

/// A note somebody wrote.
fn note_item(t: &Value) -> AnyView {
    let actor = api::s(t, "actor");
    let name = analyst_name(&actor).unwrap_or_default().to_string();
    view! {
        <div class="tl-item human">
            <div class="tl-body">
                <div class="row">
                    <strong>{name}</strong>
                    <span class="dimtext">{when::when(&api::s(t, "at"))}</span>
                </div>
                <div>{api::clean(&api::s(t, "detail"))}</div>
            </div>
        </div>
    }
    .into_any()
}

/// A step garmr took, or a tool it used.
fn step_item(t: &Value) -> AnyView {
    let actor = match api::s(t, "actor").as_str() {
        "system" => "garmr".to_string(),
        "agent" => "the model".into(),
        "router" => "choice of model".into(),
        "sla" => "deadline".into(),
        tool => status::humanize(tool),
    };
    view! {
        <li>
            <span class="dimtext">{when::when_exact(&api::s(t, "at"))}</span>
            <strong>{actor}</strong>
            <span>{api::clean(&api::s(t, "detail"))}</span>
        </li>
    }
    .into_any()
}

/// Who owns the case, how it is labelled, what it is connected to. Each action POSTs its analyst-gated route and reloads the case, so
/// the screen always shows what the store holds — never an optimistic guess.
fn collab_panel(
    store: Store,
    id: &str,
    c: &Value,
    detail: super::Fetch,
    people: People,
) -> AnyView {
    let People { principals, whoami } = people;
    let case_id = StoredValue::new(id.to_string());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<api::ApiError>::None);

    // One shared runner: POST, log to the activity center, reload the case.
    let act = move |title: &'static str, route: &'static str, body: Value| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let id = case_id.get_value();
        leptos::task::spawn_local(async move {
            let path = format!("/api/cases/{}/{}", api::enc(&id), route);
            let r = api::send_post(&path, body).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    store.log_activity(title, true, String::new(), None);
                    detail.load(format!("/api/cases/{}", api::enc(&id)));
                }
                Err(e) => {
                    store.log_activity(title, false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };

    let owner = api::s(c, "assignee");
    let owner_for_opts = owner.clone();
    let free_assignee = RwSignal::new(owner.clone());
    let assign = move |name: String| {
        let body = if name.is_empty() {
            json!({ "assignee": null })
        } else {
            json!({ "assignee": name })
        };
        act("Owner changed", "assign", body);
    };

    let late = c.get("sla").and_then(overdue);
    let tags: Vec<String> = super::arr(c, "tags")
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        // A deadline that has passed stands at the top of the page while it matters.
        .filter(|t| late.is_none() || !t.starts_with("sla:"))
        .collect();
    let tag_new = RwSignal::new(String::new());
    let add_tag = move || {
        let t = tag_new.get_untracked().trim().to_lowercase();
        if t.is_empty() {
            return;
        }
        tag_new.set(String::new());
        act("Tag added", "tags", json!({ "add": [t] }));
    };

    let linked: Vec<String> = super::arr(c, "linked_cases")
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    let link_new = RwSignal::new(String::new());
    let add_link = move || {
        let other = link_new.get_untracked().trim().to_string();
        if other.is_empty() {
            return;
        }
        link_new.set(String::new());
        act("Investigations linked", "link", json!({ "other": other }));
    };

    let owner_now = owner.clone();
    view! {
        <div class="card collab">
            <div class="collab-row">
                <span class="collab-k">"Owner"</span>
                {move || {
                    let mut names: Vec<String> = principals.rows("principals").iter()
                        .map(|p| api::s(p, "user"))
                        .filter(|u| !u.is_empty())
                        .collect();
                    if names.is_empty() {
                        // No identity directory (open-loopback dev) — the server
                        // accepts free-text names there, so offer exactly that.
                        return view! {
                            <input class="grow" aria-label="Owner" placeholder="Nobody has taken it"
                                prop:value=move || free_assignee.get()
                                prop:disabled=move || busy.get()
                                on:input=move |ev| free_assignee.set(event_target_value(&ev))/>
                            <button class="btn sm" prop:disabled=move || busy.get()
                                on:click=move |_| assign(free_assignee.get_untracked().trim().to_string())>
                                "Assign"
                            </button>
                        }.into_any();
                    }
                    // The current owner may be unknown to the directory (assigned
                    // in the dev posture) — keep them selectable rather than
                    // silently showing someone else.
                    if !owner_for_opts.is_empty() && !names.contains(&owner_for_opts) {
                        names.insert(0, owner_for_opts.clone());
                    }
                    let current = owner_for_opts.clone();
                    view! {
                        <select class="grow" prop:disabled=move || busy.get()
                            aria-label="Owner"
                            on:change=move |ev| assign(event_target_value(&ev))>
                            <option value="" selected=current.is_empty()>"Nobody has taken it"</option>
                            {names.into_iter().map(|n| {
                                let sel = n == current;
                                let value = n.clone();
                                view! { <option value=value selected=sel>{n}</option> }
                            }).collect_view()}
                        </select>
                    }.into_any()
                }}
                // The common case in one click. Taking it also stops the clock that
                // says nobody has.
                {move || {
                    let me = whoami.data.get().map(|v| api::s(&v, "user")).unwrap_or_default();
                    (!me.is_empty() && me != owner_now).then(|| view! {
                        <button class="btn primary sm" prop:disabled=move || busy.get()
                            on:click=move |_| assign(me.clone())>"Take it"</button>
                    })
                }}
            </div>
            <div class="collab-row">
                <span class="collab-k">"Tags"</span>
                <span class="tags">
                    {tags.into_iter().map(|t| {
                        let t_removed = t.clone();
                        let said = tag_words(&t);
                        let aria = format!("Remove the tag {said}");
                        view! {
                            <span class="tag">{said}
                                <button class="linkish subtle" aria-label=aria
                                    prop:disabled=move || busy.get()
                                    on:click=move |_| act("Tag removed", "tags",
                                        json!({ "remove": [t_removed.clone()] }))>{crate::icons::icon(crate::icons::CLOSE)}</button>
                            </span>
                        }
                    }).collect_view()}
                </span>
                <input class="grow" aria-label="New tag" placeholder="New tag"
                    prop:value=move || tag_new.get()
                    prop:disabled=move || busy.get()
                    on:input=move |ev| tag_new.set(event_target_value(&ev))
                    on:keydown=move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { add_tag() }/>
                <button class="btn sm" prop:disabled=move || busy.get() || tag_new.get().trim().is_empty()
                    on:click=move |_| add_tag()>"Add"</button>
            </div>
            <div class="collab-row">
                <span class="collab-k">"Belongs with"{ui::help_tip("Other investigations about the same incident. The link shows on both.")}</span>
                {(!linked.is_empty()).then(|| view! {
                    <span class="tags">
                        {linked.into_iter().map(|other| {
                            let short: String = other.chars().take(8).collect();
                            view! {
                                <ui::ViewLink view=View::Investigation(other) class="tag">
                                    {short}
                                </ui::ViewLink>
                            }
                        }).collect_view()}
                    </span>
                })}
                <input class="grow mono" aria-label="ID of the other investigation" placeholder="ID of another"
                    prop:value=move || link_new.get()
                    prop:disabled=move || busy.get()
                    on:input=move |ev| link_new.set(event_target_value(&ev))
                    on:keydown=move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { add_link() }/>
                <button class="btn sm" prop:disabled=move || busy.get() || link_new.get().trim().is_empty()
                    on:click=move |_| add_link()>"Link"</button>
            </div>
            {move || err.get().map(super::error_state)}
        </div>
    }
    .into_any()
}

/// The composer under the notes. A note is a
/// transcript entry stamped `analyst:<name>` by the server, with an entry id so
/// it survives a concurrent agent snapshot; the audit ledger records who and
/// when (the transcript holds the content).
fn note_composer(store: Store, id: &str, detail: super::Fetch) -> AnyView {
    let case_id = StoredValue::new(id.to_string());
    let text = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let submit = move || {
        let t = text.get_untracked().trim().to_string();
        if t.is_empty() || busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let id = case_id.get_value();
        leptos::task::spawn_local(async move {
            let path = format!("/api/cases/{}/comment", api::enc(&id));
            let r = api::send_post(&path, json!({ "text": t })).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    store.log_activity("Note added", true, String::new(), None);
                    text.set(String::new());
                    detail.load(format!("/api/cases/{}", api::enc(&id)));
                }
                Err(e) => {
                    store.log_activity("Adding the note failed", false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    view! {
        <div class="human-card note-composer">
            <label>"Write a note"
                <textarea rows="2" placeholder="What you checked and what you found"
                    prop:value=move || text.get()
                    on:input=move |ev| text.set(event_target_value(&ev))></textarea>
            </label>
            <div class="row">
                <button class="btn" prop:disabled=move || busy.get() || text.get().trim().is_empty()
                    on:click=move |_| submit()>
                    {move || if busy.get() { "Adding…" } else { "Add note" }}
                </button>
                {move || err.get().map(super::error_state)}
            </div>
        </div>
    }
    .into_any()
}

/// A verdict in words.
fn verdict_label(disposition: &str) -> String {
    match disposition {
        "needs_human" => "Cannot tell".into(),
        other => status::humanize(other),
    }
}

/// Why garmr has no verdict, in its own words: the last thing it wrote down before
/// it gave up.
fn why_no_verdict(transcript: &[Value]) -> Option<String> {
    transcript
        .iter()
        .rev()
        .filter(|t| api::s(t, "actor") == "system")
        .map(|t| api::clean(&api::s(t, "detail")))
        .find(|d| !d.is_empty() && d != "triage started")
}

/// What garmr makes of it. When it has no verdict, say so and why, rather than show
/// a blank one.
fn agent_analysis(c: &Value, transcript: &[Value], explain: super::Fetch) -> AnyView {
    let Some(v) = c.get("verdict").filter(|v| !v.is_null()) else {
        let why = why_no_verdict(transcript);
        let failed = why
            .as_deref()
            .is_some_and(|w| w.starts_with("automatic triage failed"));
        return view! {
            <div class="ai-card">
                <p>{if failed {
                    "garmr tried to assess this one and could not, so it is for you to judge."
                } else {
                    "garmr has not assessed this one, so it is for you to judge."
                }}</p>
                {why.map(|w| view! {
                    <details><summary>"Why"</summary><p class="dimtext">{w}</p></details>
                })}
            </div>
        }
        .into_any();
    };
    let verdict = api::s(v, "disposition");
    let class = match verdict.as_str() {
        "malicious" | "needs_human" => "bad",
        "suspicious" => "warn",
        "benign" => "pass",
        _ => "dim",
    };
    let sure = v.get("confidence").and_then(Value::as_f64).unwrap_or(0.0);
    let rationale = api::clean(&api::s(v, "rationale"));
    let action = api::clean(&api::s(v, "proposed_action"));
    view! {
        <div class="ai-card">
            <div class="row">
                {ui::pill(class, verdict_label(&verdict))}
                <span class="dimtext">"How sure"</span>
                {ui::confidence(sure)}
            </div>
            {(!rationale.is_empty()).then(|| view! { <p class="answer">{rationale}</p> })}
            {(!action.is_empty()).then(|| view! {
                <p><strong>"Suggests: "</strong>{action}</p>
            })}
            <p class="ai-note dimtext">"Written by a model. Check it against what happened."</p>
            {move || explain.data.get().map(|e| explain_block(&e))}
        </div>
    }
    .into_any()
}

/// What one part of the setup behind a verdict was, and whether it still is:
/// (what, which, a word about now).
fn made_with(p: &Value) -> (String, String, &'static str) {
    let name = api::clean(&api::s(p, "name"));
    let version: String = api::s(p, "recorded").chars().take(12).collect();
    let which = match (name.is_empty(), version.is_empty()) {
        (false, false) => format!("{name} ({version})"),
        (false, true) => name,
        _ => version,
    };
    let now = match api::s(p, "drift").as_str() {
        "active" => "still in use",
        "drift" => "changed since",
        _ => "",
    };
    (status::humanize(&api::s(p, "kind")), which, now)
}

/// Which model, prompt and tools made the verdict, and where it stands in the audit
/// ledger. For the day somebody has to account for it, so it is folded.
fn explain_block(e: &Value) -> Option<AnyView> {
    let parts = super::arr(e, "provenance");
    let audit_ids = super::arr(e, "audit_ids");
    if parts.is_empty() && audit_ids.is_empty() {
        return None;
    }
    Some(
        view! {
            <details class="rawblock">
                <summary>"What made this assessment"</summary>
                {ui::facts(parts.iter().map(|p| {
                    let (kind, which, now) = made_with(p);
                    (kind, view! {
                        <span class="mono">{which}</span>
                        {(!now.is_empty()).then(|| view! { <span class="dimtext">{format!(", {now}")}</span> })}
                    }.into_any())
                }).collect())}
                {(!audit_ids.is_empty()).then(|| view! {
                    <div class="row">
                        {audit_ids.into_iter().map(|a| ui::audit_ref(a.as_str().unwrap_or_default())).collect_view()}
                    </div>
                })}
            </details>
        }
        .into_any(),
    )
}

/// What a person can decide: the API's word for it, and what it means.
const VERDICTS: [(&str, &str); 4] = [
    ("benign", "Expected, or nothing to worry about"),
    ("suspicious", "Not proven, but not right either"),
    ("malicious", "An attack or misuse"),
    ("needs_human", "Somebody has to find out more"),
];

/// How serious a case is taken to be before anybody has judged it, from the level
/// of its rule. A fixed number here used to put "3" on a critical case.
fn severity_of(level: &str) -> u8 {
    match level {
        "critical" => 9,
        "high" => 7,
        "medium" => 5,
        "low" => 3,
        _ => 1,
    }
}

/// The analyst-decision panel: the recorded decision if any, and a form to record
/// one (POST /api/cases/:id/decision, analyst-tier, audited). Recording normally
/// closes the case, because that is what a decision is for; a closed one shows how
/// to take it back instead of the form.
///
/// No verdict is chosen beforehand, and nothing can be saved until one is. With
/// "benign" filled in, one click too many closed a critical case as harmless.
fn decision_panel(
    store: Store,
    id: &str,
    state: &str,
    level: &str,
    detail: super::Fetch,
    history: super::Fetch,
) -> AnyView {
    let closed = state == "closed";
    let id = id.to_string();
    let disp = RwSignal::new("");
    let narrative = RwSignal::new(String::new());
    let initial = severity_of(level);
    let severity = RwSignal::new(initial);
    let busy = RwSignal::new(false);
    let result = RwSignal::new(Option::<Result<String, api::ApiError>>::None);

    let case_id = StoredValue::new(id.clone());
    let submit = {
        move |close: bool| {
            if busy.get_untracked() || disp.get_untracked().is_empty() {
                return;
            }
            busy.set(true);
            result.set(None);
            let body = json!({
                "disposition": disp.get_untracked(),
                "severity": severity.get_untracked(),
                "narrative": narrative.get_untracked(),
                "resolve": close,
            });
            let id = case_id.get_value();
            leptos::task::spawn_local(async move {
                let r =
                    api::send_post(&format!("/api/cases/{}/decision", api::enc(&id)), body).await;
                busy.set(false);
                match r {
                    Ok(v) => {
                        let audit = v
                            .get("decision")
                            .and_then(|d| d.get("audit_id"))
                            .and_then(Value::as_str)
                            .map(String::from);
                        store.log_activity(
                            if close {
                                "Investigation closed"
                            } else {
                                "Decision saved"
                            },
                            true,
                            String::new(),
                            audit.clone(),
                        );
                        result.set(Some(Ok(audit.unwrap_or_default())));
                        // Refresh the history so the new decision shows, and the
                        // case so its state does.
                        history.load(format!("/api/cases/{}/history", api::enc(&id)));
                        detail.load(format!("/api/cases/{}", api::enc(&id)));
                    }
                    Err(e) => {
                        store.log_activity(
                            "Saving the decision failed",
                            false,
                            e.to_string(),
                            None,
                        );
                        result.set(Some(Err(e)));
                    }
                }
            });
        }
    };

    // If a decision already exists, show it (still allow recording a superseding one).
    let existing = move || {
        history
            .data
            .get()
            .as_ref()
            .and_then(|h| h.get("current"))
            .and_then(|c| c.get("decision"))
            .filter(|d| !d.is_null())
            .cloned()
    };

    let recorded = move || {
        existing().map(|d| {
            view! {
                <div class="banner pass">
                    <strong>{verdict_label(&api::s(&d, "disposition"))}</strong>
                    {format!(", decided by {} ", api::s(&d, "principal"))}
                    {when::when(&api::s(&d, "created_at"))}
                    {Some(api::clean(&api::s(&d, "narrative"))).filter(|n| !n.is_empty())
                        .map(|n| view! { <div class="dimtext">{n}</div> })}
                </div>
            }
        })
    };

    if closed {
        return view! {
            <div class="human-card">
                {recorded}
                {reopen_form(store, &id, detail)}
            </div>
        }
        .into_any();
    }

    view! {
        <div class="human-card">
            {recorded}
            <fieldset class="verdicts">
                <legend>"What was it?"</legend>
                {VERDICTS.into_iter().map(|(v, means)| view! {
                    <label class="verdict" class:chosen=move || disp.get() == v>
                        <input type="radio" name="verdict" value=v
                            prop:checked=move || disp.get() == v
                            on:change=move |_| disp.set(v)/>
                        <span>
                            <strong>{verdict_label(v)}</strong>
                            <span class="dimtext">{means}</span>
                        </span>
                    </label>
                }).collect_view()}
            </fieldset>
            <div class="form-grid">
                <label class="wide">"Why"
                    <textarea rows="3" placeholder="What you saw that settled it"
                        prop:value=move || narrative.get()
                        on:input=move |ev| narrative.set(event_target_value(&ev))></textarea>
                </label>
                <label class="wide severity">
                    <span>"How serious, from 0 to 10"</span>
                    <input type="number" min="0" max="10" prop:value=move || severity.get().to_string()
                        on:input=move |ev| severity.set(event_target_value(&ev).parse().unwrap_or(initial).min(10))/>
                </label>
            </div>
            <div class="row">
                // A case that somebody still has to look into has nothing to close it
                // with. The button says what it will do.
                {move || (disp.get() != "needs_human").then(|| view! {
                    <button class="btn primary" prop:disabled=move || busy.get() || disp.get().is_empty()
                        on:click=move |_| submit(true)>
                        {move || match (busy.get(), disp.get()) {
                            (true, _) => "Saving…".to_string(),
                            (false, "") => "Close it".into(),
                            (false, v) => format!("Close as {v}"),
                        }}
                    </button>
                })}
                <button class="btn" prop:disabled=move || busy.get() || disp.get().is_empty()
                    on:click=move |_| submit(false)>"Save and keep open"</button>
                {move || result.get().map(|r| match r {
                    Ok(audit) => view! { <span class="row">{ui::pill("pass", "saved")}{ui::audit_ref(&audit)}</span> }.into_any(),
                    Err(e) => super::error_state(e),
                })}
            </div>
        </div>
    }
    .into_any()
}

/// Take a closed case back into the queue. The decision that closed it stays on
/// the record; the next one supersedes it.
fn reopen_form(store: Store, id: &str, detail: super::Fetch) -> AnyView {
    let case_id = StoredValue::new(id.to_string());
    let reason = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let reopen = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let id = case_id.get_value();
        let body = json!({ "reason": reason.get_untracked().trim() });
        leptos::task::spawn_local(async move {
            let r = api::send_post(&format!("/api/cases/{}/reopen", api::enc(&id)), body).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    store.log_activity("Investigation reopened", true, String::new(), None);
                    detail.load(format!("/api/cases/{}", api::enc(&id)));
                }
                Err(e) => {
                    store.log_activity("Reopening failed", false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    view! {
        <p>"This investigation is closed. If the same thing happens again, a new one opens."</p>
        <div class="form-grid">
            <label class="wide">"Why it needs another look"
                <input prop:value=move || reason.get()
                    on:input=move |ev| reason.set(event_target_value(&ev))/>
            </label>
        </div>
        <div class="row">
            <button class="btn" prop:disabled=move || busy.get() on:click=move |_| reopen()>
                {move || if busy.get() { "Reopening…" } else { "Reopen" }}
            </button>
            {move || err.get().map(super::error_state)}
        </div>
    }
    .into_any()
}

/// How long a note about known activity can last, as the menu offers it. The
/// server refuses more than half a year.
const NOTE_DAYS: [(i64, &str); 4] = [
    (7, "a week"),
    (30, "a month"),
    (90, "three months"),
    (180, "half a year"),
];

/// Say that this rule firing from this address is expected, so that the suggested
/// order puts the next such case last. Shown only where there is an address: a
/// note without one would also cover whoever attacks that host next.
fn known_activity_form(store: Store, id: &str, event: &Value) -> Option<AnyView> {
    // Only this field: it is the one the server matches a note against.
    let source = event::field(event, "src_ip");
    if source.is_empty() {
        return None;
    }
    let case_id = StoredValue::new(id.to_string());
    let reason = RwSignal::new(String::new());
    let owner = RwSignal::new(String::new());
    let days = RwSignal::new(NOTE_DAYS[1].0);
    let busy = RwSignal::new(false);
    let result = RwSignal::new(Option::<Result<String, api::ApiError>>::None);
    let save = move || {
        if busy.get_untracked() || reason.get_untracked().trim().is_empty() {
            return;
        }
        busy.set(true);
        result.set(None);
        let id = case_id.get_value();
        let body = json!({
            "reason": reason.get_untracked().trim(),
            "owner": owner.get_untracked().trim(),
            "days": days.get_untracked(),
        });
        leptos::task::spawn_local(async move {
            let path = format!("/api/cases/{}/known-activity", api::enc(&id));
            let r = api::send_post(&path, body).await;
            busy.set(false);
            match r {
                Ok(v) => {
                    let note = v.get("known_activity").cloned().unwrap_or(Value::Null);
                    let source = api::s(&note, "source");
                    store.log_activity("Known activity noted", true, source, None);
                    reason.set(String::new());
                    result.set(Some(Ok(api::s(&note, "expires_at"))));
                }
                Err(e) => {
                    store.log_activity("Noting known activity failed", false, e.to_string(), None);
                    result.set(Some(Err(e)));
                }
            }
        });
    };
    Some(
        view! {
            <details class="human-card known">
                <summary>{format!("Expect this from {source} again")}</summary>
                <p class="sub">"For a scanner, a backup job or a test you know about. The same rule from \
                    the same address still opens an investigation, and it comes last in the order \
                    “Most unusual first”. Nothing is hidden or closed."</p>
                <div class="form-grid">
                    <label class="wide">"What it is"
                        <input placeholder="weekly vulnerability scan" prop:value=move || reason.get()
                            on:input=move |ev| reason.set(event_target_value(&ev))/>
                    </label>
                    <label>"Who answers for it"
                        <input placeholder="you, if left empty" prop:value=move || owner.get()
                            on:input=move |ev| owner.set(event_target_value(&ev))/>
                    </label>
                    <label>"Expected for"
                        <select on:change=move |ev| {
                            days.set(event_target_value(&ev).parse().unwrap_or(NOTE_DAYS[1].0))
                        }>
                            {NOTE_DAYS.into_iter().map(|(n, label)| view! {
                                <option value=n.to_string() selected=move || days.get() == n>{label}</option>
                            }).collect_view()}
                        </select>
                    </label>
                </div>
                <div class="row">
                    <button class="btn" prop:disabled=move || busy.get() || reason.get().trim().is_empty()
                        on:click=move |_| save()>"Save the note"</button>
                    {move || result.get().map(|r| match r {
                        Ok(until) => ui::pill("pass", format!("saved, expires {}", when::text(&until))),
                        Err(e) => super::error_state(e),
                    })}
                </div>
            </details>
        }
        .into_any(),
    )
}

/// How often the case has been judged, when that is more than once. Every version is
/// kept, so that nobody can quietly change their mind.
fn record_history(history: super::Fetch) -> AnyView {
    view! {
        {move || {
            let n = |key: &str| history.rows(key).len() as i64;
            let missed = n("false_negatives");
            let parts: Vec<String> = [
                (n("predictions"), "assessment by garmr", "assessments by garmr"),
                (n("decisions"), "decision", "decisions"),
                (n("incident_outcomes"), "final outcome", "final outcomes"),
            ]
            .into_iter()
            .filter(|(n, _, _)| *n > 0)
            .map(|(n, one, many)| ui::count(n, one, many))
            .collect();
            (!parts.is_empty() || missed > 0).then(|| view! {
                <p class="sub">
                    {format!("On record: {}. Earlier versions are kept.", parts.join(", "))}
                    {(missed > 0).then(|| view! {
                        " "<span class="bad-text">{format!("garmr missed this {}.",
                            ui::count(missed, "time", "times"))}</span>
                    })}
                </p>
            })
        }}
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The queue request carries exactly the filters that are set — an empty
    /// filter must not appear, or the server would match the empty string.
    #[test]
    fn cases_url_carries_only_set_filters() {
        assert_eq!(cases_url("all", "", "", ""), "/api/cases");
        assert_eq!(
            cases_url("needs_human", "", "", ""),
            "/api/cases?state=needs_human"
        );
        assert_eq!(
            cases_url("escalated", "alice", "escalation", "severity"),
            "/api/cases?state=escalated&assignee=alice&tag=escalation&order=severity"
        );
    }

    /// The queue opens on the work that is left. A finished case among it reads as
    /// one that still waits.
    #[test]
    fn the_queue_opens_on_open_cases() {
        assert_eq!(cases_url("", "", "", ""), "/api/cases?state=open");
        assert_eq!(LANES[0], ("", "open"));
    }

    /// The unowned lane's sentinel survives percent-encoding round-trip intact
    /// (parens are reserved-ish characters; the server matches the literal).
    #[test]
    fn unassigned_lane_is_percent_encoded() {
        assert_eq!(
            cases_url("all", "(unassigned)", "", ""),
            "/api/cases?assignee=%28unassigned%29"
        );
    }

    /// A deadline that holds is no news. One that ran out says which, because the
    /// two are mended differently: somebody takes it, or somebody decides.
    #[test]
    fn a_deadline_speaks_only_when_it_has_passed() {
        let sla =
            |ack: bool, resolve: bool| json!({ "ack_breached": ack, "resolve_breached": resolve });
        assert_eq!(overdue(&sla(false, false)), None);
        assert_eq!(overdue(&sla(true, false)), Some("not taken in time"));
        assert_eq!(overdue(&sla(false, true)), Some("decision overdue"));
        assert_eq!(overdue(&sla(true, true)), Some("decision overdue"));
    }

    /// The queue can be searched by what it shows, not only by the rule's id.
    #[test]
    fn a_case_is_found_by_who_where_and_what() {
        let c = json!({ "id": "912aaef2", "trigger": {
            "rule_id": "ssh_brute_burst", "rule_title": "SSH brute force",
            "event": { "host": "db-1", "fields": { "src_ip": "198.51.100.23", "user": "Postgres" } },
        }});
        for typed in [
            "brute force",
            "brute_burst",
            "198.51",
            "postgres",
            "db-1",
            "912a",
        ] {
            assert!(searchable(&c).contains(typed), "{typed}");
        }
    }

    /// The severity a decision starts from is the case's own.
    #[test]
    fn a_critical_case_does_not_start_as_a_minor_one() {
        assert!(severity_of("critical") > severity_of("high"));
        assert!(severity_of("high") > severity_of("medium"));
        assert!(severity_of("medium") > severity_of("low"));
        assert!(severity_of("critical") <= 10);
    }

    /// A correlation is written when its window closes, so the events it is about
    /// lie before it.
    #[test]
    fn the_events_around_a_case_are_in_the_window() {
        const HOUR: i64 = 3_600_000;
        let at = 100 * HOUR;
        assert_eq!(window_around(at, false), (99 * HOUR, 101 * HOUR));
        assert_eq!(window_around(at, true), (76 * HOUR, 101 * HOUR));
    }

    #[test]
    fn garmr_says_why_it_has_no_verdict() {
        let step = |actor: &str, detail: &str| json!({ "actor": actor, "detail": detail });
        let t = [
            step("system", "triage started"),
            step("system", "the model declined to analyze the case"),
            step("sla", "ack SLA breached"),
        ];
        assert_eq!(
            why_no_verdict(&t).as_deref(),
            Some("the model declined to analyze the case")
        );
        assert_eq!(why_no_verdict(&t[..1]), None);
    }

    /// The server sends each part of the setup as an object. It used to be printed
    /// as JSON, under the name "reasoning chain".
    #[test]
    fn what_made_a_verdict_is_said_in_words() {
        let p = json!({
            "kind": "prompt", "name": "triage", "recorded": "0123456789abcdef",
            "active": "ffff", "drift": "drift"
        });
        assert_eq!(
            made_with(&p),
            (
                "Prompt".into(),
                "triage (0123456789ab)".into(),
                "changed since"
            )
        );
    }

    /// Breached cases float to the top; everything else keeps the server's
    /// newest-first order — including relative order among the breached.
    #[test]
    fn breached_cases_sort_first_and_stably() {
        let row = |id: &str, breached: bool| serde_json::json!({ "id": id, "sla": { "ack_breached": breached } });
        let rows = vec![
            row("a", false),
            row("b", true),
            serde_json::json!({ "id": "c" }), // no sla block at all
            row("d", true),
        ];
        let sorted: Vec<String> = breached_first(rows)
            .iter()
            .map(|c| api::s(c, "id"))
            .collect();
        assert_eq!(sorted, ["b", "d", "a", "c"]);
    }

    /// The server stamps analyst writes `analyst:<name>`; everything else in a
    /// transcript is a machine actor and must not render as a person.
    #[test]
    fn analyst_entries_are_recognized_by_actor_prefix() {
        assert_eq!(analyst_name("analyst:alice"), Some("alice"));
        assert_eq!(analyst_name("agent"), None);
        assert_eq!(analyst_name("router"), None);
        assert_eq!(analyst_name("system"), None);
        // Degenerate stamp: empty name is not a person.
        assert_eq!(analyst_name("analyst:"), None);
        // A tool that happens to contain the word is not an analyst.
        assert_eq!(analyst_name("log_analyst_tool"), None);
    }
}
