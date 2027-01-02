// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Reports to an authority, on the page of the case they are about: what has to be
//! sent and by when, the questions with what garmr has seen next to them, and the
//! document to send. garmr sends nothing itself.

use std::collections::BTreeMap;

use leptos::prelude::*;
use serde_json::{json, Value};

use crate::{api, ui, Store};

/// How long there is left, in the words one would use about it.
fn left(due_ms: i64, now_ms: i64) -> String {
    const HOUR: i64 = 3_600_000;
    let (away, word) = if due_ms >= now_ms {
        (due_ms - now_ms, "left")
    } else {
        (now_ms - due_ms, "late")
    };
    let hours = away / HOUR;
    match hours {
        0 => format!("under an hour {word}"),
        1 => format!("1 hour {word}"),
        2..=71 => format!("{hours} hours {word}"),
        _ => format!("{} days {word}", hours / 24),
    }
}

fn ms(iso: &str) -> Option<i64> {
    let t = js_sys::Date::parse(iso);
    (!t.is_nan()).then_some(t as i64)
}

/// A moment in the reader's own time zone.
fn local(iso: &str) -> String {
    ms(iso).map_or_else(|| iso.to_string(), api::local_dt)
}

/// The date of a stage and how long is left, for the row that points here.
pub fn due(next: &Value) -> String {
    let due = api::s(next, "due");
    match ms(&due) {
        Some(d) => format!(
            "due {} ({})",
            api::local_dt(d),
            left(d, js_sys::Date::now() as i64)
        ),
        None => format!("due {due}"),
    }
}

/// A button that opens a document the server writes.
pub fn document_button(store: Store, label: &'static str, path: String, name: String) -> AnyView {
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let open = move || {
        let (path, name) = (path.clone(), name.clone());
        err.set(None);
        leptos::task::spawn_local(async move {
            if let Err(e) = api::open_document(&path, &name).await {
                store.log_activity("Opening the document failed", false, e.to_string(), None);
                err.set(Some(e));
            }
        });
    };
    view! {
        <button class="btn ghost" on:click=move |_| open()>{label}</button>
        {move || err.get().map(super::error_state)}
    }
    .into_any()
}

/// The reports about one case, and how to start one.
pub fn section(store: Store, case_id: &str) -> AnyView {
    let case_id = StoredValue::new(case_id.to_string());
    let reports = super::Fetch::new();
    let reload = move || {
        reports.load(format!(
            "/api/reports?case_id={}",
            api::enc(&case_id.get_value())
        ));
    };
    reload();
    // Which reports there are decides what is drawn. A change inside one must not
    // draw its neighbours again, and take along what is being written in them.
    let ids = Memo::new(move |_| {
        reports
            .rows("reports")
            .iter()
            .map(|r| api::s(r, "id"))
            .collect::<Vec<_>>()
    });
    view! {
        <section class="sect">
            <h3>"Reports to authorities"{ui::help_tip("When an incident has to be reported, garmr keeps the deadlines, asks what the authority asks, and writes the document. You decide whether it must be reported, and you send it.")}</h3>
            {move || reports.err.get().map(super::error_state)}
            {move || ids.get().into_iter().map(|id| report_card(store, &id)).collect_view()}
            {start_form(store, case_id, reload)}
        </section>
    }
    .into_any()
}

/// Decide that the incident must be reported.
fn start_form(
    store: Store,
    case_id: StoredValue<String>,
    started: impl Fn() + Copy + Send + Sync + 'static,
) -> AnyView {
    let templates = super::Fetch::new();
    templates.load("/api/report-templates".into());
    let chosen = RwSignal::new(String::new());
    let known_at = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let template = move || {
        let rows = templates.rows("templates");
        let want = chosen.get();
        rows.iter()
            .find(|t| api::s(t, "id") == want)
            .or(rows.first())
            .cloned()
    };
    let start = move || {
        let Some(t) = untrack(template) else { return };
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let mut body = json!({ "case_id": case_id.get_value(), "template": api::s(&t, "id") });
        if let Some(at) = api::parse_local(&known_at.get_untracked()) {
            body["known_at"] = json!(api::iso_ms(at));
        }
        leptos::task::spawn_local(async move {
            let r = api::send_post("/api/reports", body).await;
            busy.set(false);
            match r {
                Ok(v) => {
                    let what = format!("case {}", api::s(&v, "case_id"));
                    store.log_activity("Report to an authority started", true, what, None);
                    started();
                }
                Err(e) => {
                    store.log_activity("Starting the report failed", false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    view! {
        <details class="human-card known">
            <summary>"This incident must be reported to an authority"</summary>
            {move || templates.err.get().map(super::error_state)}
            <div class="form-grid">
                <label class="wide">"Which duty"
                    <select on:change=move |ev| chosen.set(event_target_value(&ev))>
                        {move || templates.rows("templates").into_iter().map(|t| view! {
                            <option value=api::s(&t, "id")>{api::s(&t, "title")}</option>
                        }).collect_view()}
                    </select>
                </label>
                <label class="wide">
                    {move || match template() {
                        Some(t) => format!("When the clock started: {}", api::s(&t, "clock_starts")),
                        None => "When the clock started".to_string(),
                    }}
                    <input type="datetime-local" prop:value=move || known_at.get()
                        on:input=move |ev| known_at.set(event_target_value(&ev))/>
                    <span class="sub">"Your local time. Leave it empty if it is now."</span>
                </label>
            </div>
            {move || template().map(|t| view! { <p class="sub">{api::s(&t, "advice")}</p> })}
            <div class="row">
                <button class="btn" prop:disabled=move || busy.get() on:click=move |_| start()>
                    {move || if busy.get() { "Starting…" } else { "Start the report" }}
                </button>
                {move || err.get().map(super::error_state)}
            </div>
        </details>
    }
    .into_any()
}

/// One report: its dates, the questions of one stage, and what to do with it.
fn report_card(store: Store, id: &str) -> AnyView {
    let id = StoredValue::new(id.to_string());
    let report = super::Fetch::new();
    let reload = move || report.load(format!("/api/reports/{}", api::enc(&id.get_value())));
    reload();
    // Survive every reload: what is being written, and which stage is open.
    let drafts = RwSignal::new(BTreeMap::<String, String>::new());
    let stage = RwSignal::new(String::new());
    view! {
        <div class="human-card">
            {move || {
                if let Some(e) = report.err.get() {
                    return super::error_state(e);
                }
                match report.data.get() {
                    None => ui::loading("loading the report…"),
                    Some(r) => report_body(store, id, &r, drafts, stage, reload),
                }
            }}
        </div>
    }
    .into_any()
}

fn report_body(
    store: Store,
    id: StoredValue<String>,
    r: &Value,
    drafts: RwSignal<BTreeMap<String, String>>,
    stage: RwSignal<String>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
) -> AnyView {
    let t = r.get("template").cloned().unwrap_or(Value::Null);
    let head = view! {
        <h4>{api::s(&t, "title")}</h4>
        <p class="sub">
            {format!("Known since {}. Send it to {}. ", local(&api::s(r, "known_at")), api::s(&t, "submit_to"))}
            <a href=api::s(&t, "url") target="_blank" rel="noopener noreferrer">{api::s(&t, "basis")}</a>
        </p>
    };
    if let Some(w) = r.get("withdrawn").filter(|w| !w.is_null()) {
        return view! {
            {head}
            {ui::banner("", format!("Withdrawn by {} {}: {}",
                api::s(w, "by"), local(&api::s(w, "at")), api::clean(&api::s(w, "reason"))))}
        }
        .into_any();
    }
    let now = js_sys::Date::now() as i64;
    let stages = super::arr(r, "stages");
    if stage.get_untracked().is_empty() {
        let next = r
            .get("next")
            .map(|n| api::s(n, "stage"))
            .unwrap_or_default();
        stage.set(next);
    }
    let rows = stages
        .iter()
        .map(|s| {
            let sid = api::s(s, "id");
            let sent = s.get("sent").filter(|v| !v.is_null());
            let due = api::s(s, "due");
            let overdue = s.get("overdue").and_then(Value::as_bool) == Some(true);
            let status = match sent {
                Some(v) => {
                    let reference = api::s(v, "reference");
                    let text = format!("sent {} by {}", local(&api::s(v, "at")), api::s(v, "by"));
                    view! {
                        {ui::pill("pass", text)}
                        {(!reference.is_empty()).then(|| view! { <div class="dimtext">{reference}</div> })}
                    }
                    .into_any()
                }
                None if s.get("optional").and_then(Value::as_bool) == Some(true) => {
                    ui::pill("dim", "only if asked for")
                }
                None => {
                    let text = ms(&due).map(|d| left(d, now)).unwrap_or_default();
                    ui::pill(if overdue { "bad" } else { "warn" }, text)
                }
            };
            let (pick, current) = (sid.clone(), sid.clone());
            view! {
                <tr>
                    <td>
                        <button class="linkish" aria-pressed=move || (stage.get() == current).to_string()
                            on:click=move |_| stage.set(pick.clone())>{api::s(s, "title")}</button>
                        <div class="dimtext">{api::s(s, "reference")}</div>
                    </td>
                    <td>{local(&due)}</td>
                    <td>{status}</td>
                    <td class="num">{api::num(s, "unanswered").to_string()}</td>
                </tr>
            }
        })
        .collect_view()
        .into_any();
    let report = r.clone();
    view! {
        {head}
        {super::table(&["stage", "due", "status", "not answered"], rows)}
        {move || {
            let open = stage.get();
            stages
                .iter()
                .find(|s| api::s(s, "id") == open)
                .map(|s| stage_form(store, id, &report, s, drafts, reload))
        }}
        {withdraw_form(store, id, reload)}
    }
    .into_any()
}

/// The questions of one stage, its document, and the note that it was sent.
fn stage_form(
    store: Store,
    id: StoredValue<String>,
    r: &Value,
    s: &Value,
    drafts: RwSignal<BTreeMap<String, String>>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
) -> AnyView {
    let sid = StoredValue::new(api::s(s, "id"));
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let reference = RwSignal::new(String::new());
    let post = move |what: &'static str, path: &'static str, body: Value, done: &'static str| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        leptos::task::spawn_local(async move {
            let url = format!("/api/reports/{}/{path}", api::enc(&id.get_value()));
            let r = api::send_post(&url, body).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    store.log_activity(done, true, String::new(), None);
                    if path == "answers" {
                        drafts.set(BTreeMap::new());
                    }
                    reload();
                }
                Err(e) => {
                    store.log_activity(format!("{what} failed"), false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    let save = move || {
        post(
            "Saving the answers",
            "answers",
            json!({ "answers": drafts.get_untracked() }),
            "Report answers saved",
        );
    };
    let sent = move || {
        let body = json!({
            "stage": sid.get_value(),
            "reference": reference.get_untracked().trim(),
        });
        post("Noting it as sent", "sent", body, "Report noted as sent");
    };
    let answers = r.get("answers").cloned().unwrap_or(Value::Null);
    let offered = r.get("offered").cloned().unwrap_or(Value::Null);
    let questions = super::arr(s, "fields")
        .into_iter()
        .map(|f| {
            let fid = api::s(&f, "id");
            let answer = api::s(&answers, &fid);
            let facts: Vec<String> = super::arr(&offered, &api::s(&f, "garmr"))
                .iter()
                .filter_map(|v| v.as_str().map(api::clean))
                .collect();
            let text = {
                let (fid, answer) = (fid.clone(), answer.clone());
                Memo::new(move |_| {
                    drafts.with(|d| d.get(&fid).cloned().unwrap_or_else(|| answer.clone()))
                })
            };
            let write = {
                let fid = fid.clone();
                move |v: String| {
                    drafts.update(|d| {
                        // What is back to what was saved is no change.
                        if v == answer {
                            d.remove(&fid);
                        } else {
                            d.insert(fid.clone(), v);
                        }
                    })
                }
            };
            let take = {
                let (write, facts) = (write.clone(), facts.join("\n"));
                move || write(facts.clone())
            };
            view! {
                <div class="report-q">
                    <label>{api::s(&f, "label")}
                        <textarea rows="2" prop:value=move || text.get()
                            on:input=move |ev| write(event_target_value(&ev))></textarea>
                    </label>
                    {(!facts.is_empty()).then(|| view! {
                        <div class="dimtext">
                            <span>"What garmr has seen:"</span>
                            <ul>{facts.iter().map(|f| view! { <li>{f.clone()}</li> }).collect_view()}</ul>
                            {move || text.get().is_empty().then(|| {
                                let take = take.clone();
                                view! { <button class="linkish" on:click=move |_| take()>"Start from this"</button> }
                            })}
                        </div>
                    })}
                </div>
            }
        })
        .collect_view();
    let unsaved = move || drafts.with(|d| !d.is_empty());
    let note = api::s(s, "note");
    let document = format!(
        "/api/reports/{}/document?stage={}",
        api::enc(&id.get_value()),
        api::enc(&sid.get_value())
    );
    view! {
        <h4>{api::s(s, "title")}</h4>
        {(!note.is_empty()).then(|| view! { <p class="sub">{note}</p> })}
        {(s.get("updates").and_then(Value::as_bool) == Some(true)).then(|| view! {
            <p class="sub">"Its document also repeats the earlier stages, with your latest answers."</p>
        })}
        {questions}
        <div class="row">
            <button class="btn primary" prop:disabled=move || busy.get() || !unsaved()
                on:click=move |_| save()>"Save answers"</button>
            {document_button(store, "Open document", document, format!("garmr-report-{}.html", sid.get_value()))}
            {move || unsaved().then(|| view! { <span class="dimtext">"Save first: the document holds only what is saved."</span> })}
        </div>
        <div class="form-grid">
            <label class="wide">"Receipt or case number from the authority, if you got one"
                <input prop:value=move || reference.get()
                    on:input=move |ev| reference.set(event_target_value(&ev))/>
            </label>
        </div>
        <div class="row">
            <button class="btn" prop:disabled=move || busy.get() || unsaved()
                on:click=move |_| sent()>"I have sent it"</button>
            {move || err.get().map(super::error_state)}
        </div>
    }
    .into_any()
}

/// Nothing had to be reported after all.
fn withdraw_form(
    store: Store,
    id: StoredValue<String>,
    reload: impl Fn() + Copy + Send + Sync + 'static,
) -> AnyView {
    let reason = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let withdraw = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let body = json!({ "reason": reason.get_untracked().trim() });
        leptos::task::spawn_local(async move {
            let url = format!("/api/reports/{}/withdraw", api::enc(&id.get_value()));
            let r = api::send_post(&url, body).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    store.log_activity("Report withdrawn", true, String::new(), None);
                    reload();
                }
                Err(e) => {
                    store.log_activity("Withdrawing failed", false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    view! {
        <details class="known">
            <summary>"It does not have to be reported after all"</summary>
            <p class="sub">"The deadlines stop. The report and your reason stay on the record."</p>
            <div class="form-grid">
                <label class="wide">"Why not"
                    <input prop:value=move || reason.get()
                        on:input=move |ev| reason.set(event_target_value(&ev))/>
                </label>
            </div>
            <div class="row">
                <button class="btn" prop:disabled=move || busy.get() || reason.get().trim().is_empty()
                    on:click=move |_| withdraw()>"Withdraw the report"</button>
                {move || err.get().map(super::error_state)}
            </div>
        </details>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_left_reads_as_one_would_say_it() {
        let h = 3_600_000;
        assert_eq!(left(h / 2, 0), "under an hour left");
        assert_eq!(left(h, 0), "1 hour left");
        assert_eq!(left(24 * h, 0), "24 hours left");
        assert_eq!(left(72 * h, 0), "3 days left");
        assert_eq!(left(0, 5 * h), "5 hours late");
    }
}
