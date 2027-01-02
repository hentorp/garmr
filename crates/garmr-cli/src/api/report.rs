// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What has to be told outside: incident reports to an authority, with their
//! deadlines, and a case as a document.
//!
//! garmr keeps the clocks and the questions, and offers what it has seen. The
//! answers are a person's, and so is the sending.

use std::collections::BTreeMap;

use axum::response::Response;
use chrono::{DateTime, Utc};
use garmr_core::{Case, IncidentReport, Known, ReportTemplate, Sent, Withdrawn};

use super::auth::{attributed_principal, check_analyst};
use super::document::{Block, Document, Format, Question};
use super::*;

const MAX_ANSWER: usize = 16 * 1024;
const MAX_LINE: usize = 1_024;

/// Who runs the clock of a machine that is a minute ahead is not lying.
const CLOCK_SKEW: chrono::Duration = chrono::Duration::minutes(5);

fn templates(st: &ApiState) -> Result<Vec<ReportTemplate>, (StatusCode, String)> {
    ReportTemplate::load(st.cfg.cases.report_templates_dir.as_deref()).map_err(|e| {
        tracing::error!(error = %e, "incident report template");
        // Said out loud, and not as an internal error: whoever wrote the file is
        // the one to read it.
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("an incident report template cannot be read: {e}"),
        )
    })
}

pub(super) fn time(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// A moment somebody says something happened, which cannot be ahead of us.
fn past(what: &str, t: DateTime<Utc>, now: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    if t > now + CLOCK_SKEW {
        return Err(format!("{what} is in the future"));
    }
    Ok(t)
}

fn short(what: &str, s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.len() > MAX_LINE {
        return Err(format!("{what} is too long (> {MAX_LINE} bytes)"));
    }
    Ok(s.to_string())
}

/// A report as the console reads it: every stage with its date and what it still
/// lacks.
fn view(r: &IncidentReport, now: DateTime<Utc>) -> Value {
    let stages: Vec<Value> = r
        .template
        .stages
        .iter()
        .map(|s| {
            let due = r.due(s);
            let sent = r.sent.get(&s.id);
            let contents = r.template.contents(&s.id);
            json!({
                "id": s.id,
                "title": s.title,
                "reference": s.reference,
                "note": s.note,
                "optional": s.optional,
                "due": due,
                "overdue": sent.is_none() && !s.optional && due <= now && r.withdrawn.is_none(),
                "sent": sent.map(|s| json!({
                    "at": s.at, "by": s.by, "reference": s.reference,
                })),
                "unanswered": contents
                    .iter()
                    .filter(|(_, f)| !r.answers.contains_key(&f.id))
                    .count(),
                "fields": s.fields,
                "updates": s.updates,
            })
        })
        .collect();
    json!({
        "id": r.id,
        "case_id": r.case_id,
        "template": {
            "id": r.template.id,
            "title": r.template.title,
            "basis": r.template.basis,
            "url": r.template.url,
            "submit_to": r.template.submit_to,
            "clock_starts": r.template.clock_starts,
            "advice": r.template.advice.trim(),
        },
        "known_at": r.known_at,
        "created_by": r.created_by,
        "created_at": r.created_at,
        "updated_at": r.updated_at,
        "answers": r.answers,
        "withdrawn": r.withdrawn,
        "next": r.next().map(|(s, due)| json!({
            "stage": s.id,
            "title": s.title,
            "due": due,
            "overdue": due <= now,
        })),
        "stages": stages,
    })
}

/// The case a report is about and those linked to it: one incident is seldom one
/// rule. A case that has been pruned leaves nothing to offer.
fn cases_of(st: &ApiState, case_id: &str) -> garmr_core::Result<Vec<Case>> {
    let Some(first) = st.store.state.get_case(case_id)? else {
        return Ok(Vec::new());
    };
    let linked = first.linked_cases.clone();
    let mut cases = vec![first];
    for id in linked {
        cases.extend(st.store.state.get_case(&id)?);
    }
    Ok(cases)
}

/// What garmr can offer next to the questions. Nobody is named and no log line is
/// quoted: an authority is not to be sent personal data it does not need, and what
/// is offered here is what gets copied.
fn known(st: &ApiState, cases: &[Case]) -> garmr_core::Result<BTreeMap<Known, Vec<String>>> {
    let mut out: BTreeMap<Known, Vec<String>> = BTreeMap::new();
    let org = &st.cfg.organization;
    let who: Vec<&str> = [&org.name, &org.registration_number, &org.contact]
        .into_iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    out.insert(
        Known::Organization,
        if who.is_empty() {
            vec!["Set [organization] in garmr's configuration to have this filled in.".into()]
        } else {
            vec![who.join(", ")]
        },
    );

    let mut by_time: Vec<&Case> = cases.iter().collect();
    by_time.sort_by_key(|c| c.trigger.event.ts);
    let mut course = Vec::new();
    for c in &by_time {
        course.push(format!(
            "{}: garmr's rule “{}” (level {}) matched on {}. {} in all.",
            time(c.trigger.event.ts),
            c.trigger.rule_title,
            c.trigger.level,
            c.trigger.event.host,
            match c.event_count {
                1 => "1 event".to_string(),
                n => format!("{n} events"),
            },
        ));
    }
    out.insert(Known::Course, course);
    if let Some(first) = by_time.first() {
        out.insert(
            Known::FirstSeen,
            vec![format!(
                "The first event garmr connects to it is from {}. It may have begun earlier.",
                time(first.trigger.event.ts)
            )],
        );
    }
    if let Some(last) = cases.iter().map(|c| c.updated_at).max() {
        let open = cases
            .iter()
            .filter(|c| c.state != garmr_core::CaseState::Closed)
            .count();
        out.insert(
            Known::LastSeen,
            vec![format!(
                "{open} of {} cases are still open in garmr, and the latest change is from {}.",
                cases.len(),
                time(last)
            )],
        );
    }

    let mut systems: Vec<String> = cases
        .iter()
        .map(|c| format!("{} ({})", c.trigger.event.host, c.trigger.event.service))
        .collect();
    systems.sort();
    systems.dedup();
    out.insert(Known::Systems, systems);

    let mut indicators: Vec<String> = cases
        .iter()
        .filter_map(|c| {
            let ip = c.trigger.event.src_ip().filter(|ip| !ip.is_empty())?;
            Some(format!("Source address {ip} ({})", c.trigger.rule_title))
        })
        .collect();
    indicators.sort();
    indicators.dedup();
    out.insert(Known::Indicators, indicators);

    let mut assessment = Vec::new();
    for c in &by_time {
        let view = st.store.state.case_view(&c.id)?;
        if let Some(d) = garmr_core::current_decision(&view.decisions) {
            assessment.push(format!(
                "{}: an analyst assessed “{}” as {}.",
                time(d.created_at),
                c.trigger.rule_title,
                d.disposition.as_str(),
            ));
        }
    }
    if assessment.is_empty() && !cases.is_empty() {
        assessment.push("No analyst has recorded a decision on it in garmr yet.".into());
    }
    out.insert(Known::Assessment, assessment);

    let ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
    let mut measures: Vec<(DateTime<Utc>, String)> = st
        .store
        .state
        .list_actions()?
        .into_iter()
        .filter(|a| ids.contains(&a.case_id.as_str()))
        .filter(|a| a.state == garmr_core::ActionState::Executed)
        .filter_map(|a| {
            let at = a.executed_at?;
            Some((
                at,
                format!(
                    "{}: garmr carried out {} {}.",
                    time(at),
                    a.kind.as_str(),
                    a.arg
                ),
            ))
        })
        .collect();
    measures.sort();
    out.insert(
        Known::Measures,
        measures.into_iter().map(|(_, text)| text).collect(),
    );
    Ok(out)
}

// ---- Reports ----------------------------------------------------------------

/// GET /api/report-templates
pub(super) async fn report_templates(State(st): State<ApiState>) -> ApiResult {
    Ok(Json(json!({ "templates": templates(&st)? })))
}

/// GET /api/reports[?case_id=] — newest first, with the dates still to keep.
pub(super) async fn reports(
    State(st): State<ApiState>,
    Query(p): Query<HashMap<String, String>>,
) -> ApiResult {
    let now = Utc::now();
    let case_id = p.get("case_id").filter(|c| !c.is_empty());
    let rows: Vec<Value> = st
        .store
        .state
        .list_incident_reports()
        .map_err(oops)?
        .iter()
        .filter(|r| case_id.is_none_or(|c| &r.case_id == c))
        .map(|r| view(r, now))
        .collect();
    Ok(Json(Page::from_query(&p).envelope("reports", rows)))
}

/// GET /api/reports/{id} — one report, and what garmr can offer for it.
pub(super) async fn report(State(st): State<ApiState>, Path(id): Path<String>) -> ApiResult {
    let r = find(&st, &id)?;
    let offered = known(&st, &cases_of(&st, &r.case_id).map_err(oops)?).map_err(oops)?;
    let mut v = view(&r, Utc::now());
    v["offered"] = json!(offered);
    Ok(Json(v))
}

fn find(st: &ApiState, id: &str) -> Result<IncidentReport, (StatusCode, String)> {
    st.store
        .state
        .get_incident_report(id)
        .map_err(oops)?
        .ok_or_else(|| not_found("no such report"))
}

/// A report that can still be worked on.
fn find_live(st: &ApiState, id: &str) -> Result<IncidentReport, (StatusCode, String)> {
    let r = find(st, id)?;
    if r.withdrawn.is_some() {
        return Err(bad("this report has been withdrawn — start a new one"));
    }
    Ok(r)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StartReq {
    case_id: String,
    template: String,
    /// When the incident became known as one that must be reported. Left out, it is
    /// now.
    #[serde(default)]
    known_at: Option<DateTime<Utc>>,
}

/// POST /api/reports — decide that this incident must be reported. The clocks start.
pub(super) async fn start_report(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<StartReq>,
) -> ApiResult {
    let who = check_analyst(&st, &headers)?;
    let now = Utc::now();
    let known_at =
        past("the time it became known", req.known_at.unwrap_or(now), now).map_err(bad)?;
    let template = templates(&st)?
        .into_iter()
        .find(|t| t.id == req.template)
        .ok_or_else(|| bad(format!("no report template is called {:?}", req.template)))?;
    let case = st
        .store
        .state
        .get_case(&req.case_id)
        .map_err(oops)?
        .ok_or_else(|| not_found("no such case"))?;
    let running = st.store.state.list_incident_reports().map_err(oops)?;
    if running
        .iter()
        .any(|r| r.case_id == case.id && r.template.id == template.id && r.withdrawn.is_none())
    {
        return Err(bad("there is already such a report for this case"));
    }
    let r = IncidentReport {
        id: uuid::Uuid::new_v4().to_string(),
        case_id: case.id,
        template,
        known_at,
        created_by: who.user.clone(),
        created_at: now,
        updated_at: now,
        answers: BTreeMap::new(),
        sent: BTreeMap::new(),
        reminded: BTreeMap::new(),
        withdrawn: None,
    };
    st.record_decision(
        &who,
        garmr_audit::action::REPORT_START,
        "incident_report",
        Some(&r.id),
        Some(&format!(
            "case={} template={} known_at={}",
            r.case_id,
            r.template.id,
            time(r.known_at)
        )),
    )?;
    st.store.state.put_incident_report(&r).map_err(oops)?;
    Ok(Json(view(&r, now)))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnswersReq {
    /// By field id. An empty answer takes one back.
    answers: BTreeMap<String, String>,
}

/// POST /api/reports/{id}/answers — write or change answers. The ones left out stay.
pub(super) async fn answer_report(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<AnswersReq>,
) -> ApiResult {
    let who = check_analyst(&st, &headers)?;
    let r = find_live(&st, &id)?;
    for (field, text) in &req.answers {
        if !r.template.has_field(field) {
            return Err(bad(format!("this report has no question {field:?}")));
        }
        if text.len() > MAX_ANSWER {
            return Err(bad(format!("{field}: too long (> {MAX_ANSWER} bytes)")));
        }
    }
    let changed: Vec<&str> = req.answers.keys().map(String::as_str).collect();
    st.record_decision(
        &who,
        garmr_audit::action::REPORT_ANSWER,
        "incident_report",
        Some(&id),
        Some(&changed.join(" ")),
    )?;
    change(&st, &id, |r| {
        for (field, text) in req.answers {
            match text.trim() {
                "" => r.answers.remove(&field),
                text => r.answers.insert(field, text.to_string()),
            };
        }
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SentReq {
    stage: String,
    /// When it was sent. Left out, it is now.
    #[serde(default)]
    at: Option<DateTime<Utc>>,
    /// The receipt or case number the authority gave.
    #[serde(default)]
    reference: String,
}

/// POST /api/reports/{id}/sent — note that a stage was sent to the authority, with
/// the answers as they stand. Noting it again replaces the note.
pub(super) async fn sent_report(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SentReq>,
) -> ApiResult {
    let who = check_analyst(&st, &headers)?;
    let now = Utc::now();
    let r = find_live(&st, &id)?;
    if r.template.stage(&req.stage).is_none() {
        return Err(bad(format!("this report has no stage {:?}", req.stage)));
    }
    let at = past("the time it was sent", req.at.unwrap_or(now), now).map_err(bad)?;
    if at < r.known_at {
        return Err(bad(
            "it cannot have been sent before the incident was known",
        ));
    }
    let reference = short("the reference", &req.reference).map_err(bad)?;
    st.record_decision(
        &who,
        garmr_audit::action::REPORT_SENT,
        "incident_report",
        Some(&id),
        Some(&format!(
            "stage={} at={} reference={reference}",
            req.stage,
            time(at)
        )),
    )?;
    change(&st, &id, |r| {
        let answers = r
            .template
            .contents(&req.stage)
            .iter()
            .filter_map(|(_, f)| Some((f.id.clone(), r.answers.get(&f.id)?.clone())))
            .collect();
        r.sent.insert(
            req.stage,
            Sent {
                at,
                by: who.user,
                reference,
                answers,
            },
        );
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WithdrawReq {
    reason: String,
}

/// POST /api/reports/{id}/withdraw — it turned out that nothing has to be reported.
pub(super) async fn withdraw_report(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<WithdrawReq>,
) -> ApiResult {
    let who = check_analyst(&st, &headers)?;
    find_live(&st, &id)?;
    let reason = short("the reason", &req.reason).map_err(bad)?;
    if reason.is_empty() {
        return Err(bad("say why it does not have to be reported"));
    }
    st.record_decision(
        &who,
        garmr_audit::action::REPORT_WITHDRAW,
        "incident_report",
        Some(&id),
        Some(&reason),
    )?;
    change(&st, &id, |r| {
        r.withdrawn = Some(Withdrawn {
            at: Utc::now(),
            by: who.user,
            reason,
        });
    })
}

fn change(st: &ApiState, id: &str, f: impl FnOnce(&mut IncidentReport)) -> ApiResult {
    let now = Utc::now();
    let r = st
        .store
        .state
        .mutate_incident_report(id, |r| {
            f(r);
            r.updated_at = now;
            true
        })
        .map_err(oops)?
        .ok_or_else(|| not_found("no such report"))?;
    Ok(Json(view(&r, now)))
}

// ---- Documents --------------------------------------------------------------

/// Put the export on the record. A ledger that cannot be written does not hold it
/// back: this is what an incident is explained with, on the day the disk is full.
pub(super) fn exported(
    st: &ApiState,
    headers: &axum::http::HeaderMap,
    what: &str,
    id: &str,
) -> String {
    let who = attributed_principal(st, headers).unwrap_or(garmr_core::Principal {
        user: "anonymous".into(),
        role: garmr_core::Role::Viewer,
    });
    let _ = st.record_decision(&who, garmr_audit::action::EXPORT, what, Some(id), None);
    who.user
}

/// GET /api/reports/{id}/document?stage=…&format=html|markdown
pub(super) async fn report_document(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Query(p): Query<HashMap<String, String>>,
) -> Result<Response, (StatusCode, String)> {
    let format = Format::parse(p.get("format").map(String::as_str)).map_err(bad)?;
    let r = find(&st, &id)?;
    let stage = p.get("stage").map_or("", String::as_str);
    if r.template.stage(stage).is_none() {
        return Err(bad(format!("this report has no stage {stage:?}")));
    }
    let offered = known(&st, &cases_of(&st, &r.case_id).map_err(oops)?).map_err(oops)?;
    let by = exported(&st, &headers, "incident_report", &id);
    Ok(stage_document(&r, stage, &offered, &by, Utc::now()).respond(format))
}

fn stage_document(
    r: &IncidentReport,
    stage: &str,
    offered: &BTreeMap<Known, Vec<String>>,
    by: &str,
    now: DateTime<Utc>,
) -> Document {
    let t = &r.template;
    let s = t.stage(stage).expect("the caller has looked it up");
    let sent = r.sent.get(stage);
    let answers = sent.map_or(&r.answers, |s| &s.answers);
    let fact = |k: &str, v: String| (k.to_string(), v);
    let mut facts = vec![
        fact("Duty", t.basis.clone()),
        fact("Stage", format!("{}, {}", s.title, s.reference)),
        fact("Send to", t.submit_to.clone()),
        fact("Known since", time(r.known_at)),
        fact("Due", time(r.due(s))),
        fact("Case in garmr", r.case_id.clone()),
    ];
    match sent {
        Some(s) => {
            let reference = match s.reference.as_str() {
                "" => String::new(),
                r => format!(", reference {r}"),
            };
            facts.push(fact(
                "Sent",
                format!("{} by {}{reference}", time(s.at), s.by),
            ));
        }
        None => facts.push(fact("Sent", "not noted as sent".into())),
    }
    facts.push(fact("Written out", format!("{} by {by}", time(now))));

    let mut blocks = vec![Block::Facts(facts)];
    if let Some(w) = &r.withdrawn {
        blocks.push(Block::Notice(format!(
            "Withdrawn {} by {}: {}",
            time(w.at),
            w.by,
            w.reason
        )));
    }
    let contents = t.contents(stage);
    let question = |f: &garmr_core::ReportField| {
        Block::Question(Question {
            label: f.label.clone(),
            answer: answers.get(&f.id).cloned(),
            offered: f
                .garmr
                .and_then(|k| offered.get(&k))
                .cloned()
                .unwrap_or_default(),
        })
    };
    let mut heading = "";
    for (from, f) in &contents {
        if heading != from.id {
            heading = &from.id;
            blocks.push(Block::Heading(if from.id == s.id {
                format!("{} ({})", from.title, from.reference)
            } else {
                format!("Brought up to date: {} ({})", from.title, from.reference)
            }));
        }
        blocks.push(question(f));
    }
    for text in [&s.note, &t.advice] {
        if !text.trim().is_empty() {
            blocks.push(Block::Notice(text.trim().to_string()));
        }
    }
    Document {
        title: format!("{}: {}", s.title, t.title),
        name: format!(
            "{}-{}-{}",
            t.id,
            s.id,
            r.case_id.get(..8).unwrap_or(&r.case_id)
        ),
        blocks,
    }
}

/// GET /api/cases/{id}/document?format=html|markdown — the case as garmr knows it,
/// for whoever does not sit in front of it.
pub(super) async fn case_document(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Query(p): Query<HashMap<String, String>>,
) -> Result<Response, (StatusCode, String)> {
    let format = Format::parse(p.get("format").map(String::as_str)).map_err(bad)?;
    let case = st
        .store
        .state
        .get_case(&id)
        .map_err(oops)?
        .ok_or_else(|| not_found("no such case"))?;
    let records = st.store.state.case_view(&id).map_err(oops)?;
    let reports: Vec<IncidentReport> = st
        .store
        .state
        .list_incident_reports()
        .map_err(oops)?
        .into_iter()
        .filter(|r| r.case_id == id)
        .collect();
    let related = cases_of(&st, &id).map_err(oops)?;
    let by = exported(&st, &headers, "case", &id);
    Ok(case_blocks(&case, &related[1..], &records, &reports, &by, Utc::now()).respond(format))
}

fn case_blocks(
    c: &Case,
    related: &[Case],
    records: &garmr_core::CaseDecisionView,
    reports: &[IncidentReport],
    by: &str,
    now: DateTime<Utc>,
) -> Document {
    /// A tool's answer can be a screen of JSON. The case in garmr has all of it.
    const LONGEST: usize = 2_000;
    let fact = |k: &str, v: String| (k.to_string(), v);
    let e = &c.trigger.event;
    let mut facts = vec![
        fact("Case", c.id.clone()),
        fact("State", c.state.as_str().replace('_', " ")),
        fact(
            "Rule",
            format!("{} ({})", c.trigger.rule_title, c.trigger.rule_id),
        ),
        fact("Level", c.trigger.level.clone()),
        fact("Host", e.host.to_string()),
        fact("Opened", time(c.opened_at)),
        fact("Events", c.event_count.to_string()),
        fact(
            "Owner",
            c.assignee.clone().unwrap_or_else(|| "nobody".into()),
        ),
    ];
    if !c.tags.is_empty() {
        facts.push(fact("Tags", c.tags.join(", ")));
    }
    facts.push(fact(
        "Written out",
        format!("{} by {by}, garmr {}", time(now), env!("CARGO_PKG_VERSION")),
    ));
    let mut blocks = vec![
        Block::Facts(facts),
        Block::Heading("What set it off".into()),
        Block::Text(format!("{}, from {} on {}:", time(e.ts), e.service, e.host)),
        Block::Raw(e.message.clone()),
    ];
    if !e.fields.is_empty() {
        blocks.push(Block::Facts(
            e.fields
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ));
    }

    blocks.push(Block::Heading("What people decided".into()));
    if records.decisions.is_empty() {
        blocks.push(Block::Text("Nobody has recorded a decision yet.".into()));
    }
    for d in &records.decisions {
        let mut text = format!(
            "{}: {} decided {}.",
            time(d.created_at),
            d.principal,
            d.disposition.as_str().replace('_', " ")
        );
        if !d.narrative.trim().is_empty() {
            text += &format!("\n{}", d.narrative.trim());
        }
        if let Some(id) = &d.audit_id {
            text += &format!("\nAudit record {id}");
        }
        blocks.push(Block::Text(text));
    }

    if let Some(v) = &c.verdict {
        blocks.push(Block::Heading("What the language model thought".into()));
        blocks.push(Block::Notice(
            "Written by a model. It is a suggestion, and was not checked unless a decision above \
             says so."
                .into(),
        ));
        blocks.push(Block::Text(format!(
            "{}, severity {} of 10, confidence {:.0} %.\n{}",
            v.disposition.as_str().replace('_', " "),
            v.severity,
            v.confidence * 100.0,
            v.rationale.trim()
        )));
    }

    if !c.transcript.is_empty() {
        blocks.push(Block::Heading("What happened in the case".into()));
        blocks.push(Block::List(
            c.transcript
                .iter()
                .map(|t| {
                    let actor = match t.actor.strip_prefix("analyst:") {
                        Some(name) => name.to_string(),
                        None => format!("{} (garmr)", t.actor),
                    };
                    let mut detail: String = t.detail.chars().take(LONGEST).collect();
                    if detail.len() < t.detail.len() {
                        detail += " … (cut, the rest is in garmr)";
                    }
                    format!("{} {actor}: {detail}", time(t.at))
                })
                .collect(),
        ));
    }
    if !related.is_empty() {
        blocks.push(Block::Heading("Linked cases".into()));
        blocks.push(Block::List(
            related
                .iter()
                .map(|c| {
                    format!(
                        "{}: {} on {} ({})",
                        time(c.opened_at),
                        c.trigger.rule_title,
                        c.trigger.event.host,
                        c.id
                    )
                })
                .collect(),
        ));
    }
    if !reports.is_empty() {
        blocks.push(Block::Heading("Reports to authorities".into()));
        for r in reports {
            let mut lines: Vec<String> = Vec::new();
            for s in &r.template.stages {
                match r.sent.get(&s.id) {
                    Some(sent) => lines.push(format!("{}: sent {}", s.title, time(sent.at))),
                    None if s.optional => {}
                    None => lines.push(format!("{}: due {}", s.title, time(r.due(s)))),
                }
            }
            if let Some(w) = &r.withdrawn {
                lines = vec![format!("Withdrawn {}: {}", time(w.at), w.reason)];
            }
            blocks.push(Block::Text(r.template.title.clone()));
            blocks.push(Block::List(lines));
        }
    }
    Document {
        title: format!("{} on {}", c.trigger.rule_title, e.host),
        name: format!("case-{}", c.id.get(..8).unwrap_or(&c.id)),
        blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{Server, Setup};
    use super::*;
    use garmr_core::{CaseState, Detection, Event, Role};

    fn case() -> Case {
        let now = Utc::now() - chrono::Duration::hours(2);
        let mut c = Case::open(Detection {
            rule_id: "ssh-burst".into(),
            rule_title: "SSH brute force".into(),
            level: "high".into(),
            attack: vec![],
            event: Event {
                ts: now,
                host: "web-1".into(),
                service: "sshd".into(),
                source: "journald".into(),
                environment: "test".into(),
                severity: "warning".into(),
                log_type: "system".into(),
                message: "Failed password for <script>bo.ek</script>".into(),
                fields: [
                    ("src_ip".to_string(), "203.0.113.7".to_string()),
                    ("user".to_string(), "bo.ek".to_string()),
                ]
                .into(),
            },
            observed_at: now,
            realert_secs: None,
        });
        c.state = CaseState::NeedsHuman;
        c
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_incident_is_reported_from_the_first_clock_to_the_last() {
        let srv = Server::start(Setup {
            tokens: vec![
                ("vera", Role::Viewer, "view"),
                ("anna", Role::Analyst, "act"),
            ],
            ..Default::default()
        })
        .await;
        let viewer = [("authorization", "Bearer view")];
        let analyst = [("authorization", "Bearer act")];
        let c = case();
        srv.state.store.state.put_case(&c).unwrap();

        // Only somebody who works the cases can start the clocks.
        let start = json!({"case_id": c.id, "template": "se-mcffs-2026-8"});
        assert_ne!(srv.post("/api/reports", &viewer, &start).await.status, 200);
        let r = srv.post("/api/reports", &analyst, &start).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let id = r.json()["id"].as_str().unwrap().to_string();
        assert_eq!(r.json()["next"]["stage"], "early");
        assert_eq!(r.json()["created_by"], "anna");
        let again = srv.post("/api/reports", &analyst, &start).await;
        assert_eq!(again.status, 400, "one clock for one duty");
        for bad in [
            json!({"case_id": "no", "template": "eu-nis2"}),
            json!({"case_id": c.id, "template": "no"}),
            json!({"case_id": c.id, "template": "eu-nis2",
                   "known_at": Utc::now() + chrono::Duration::days(1)}),
        ] {
            let r = srv.post("/api/reports", &analyst, &bad).await;
            assert!([400, 404].contains(&r.status), "{bad}: {}", r.status);
        }

        // What garmr offers names no person and quotes no log line.
        let r = srv.get(&format!("/api/reports/{id}"), &viewer).await;
        let offered = r.json()["offered"].to_string();
        assert!(offered.contains("203.0.113.7") && offered.contains("web-1"));
        assert!(!offered.contains("bo.ek"), "{offered}");

        // Answer, print, send.
        let path = format!("/api/reports/{id}/answers");
        let answers = json!({"answers": {"course": "They guessed <b>passwords</b>."}});
        assert_ne!(srv.post(&path, &viewer, &answers).await.status, 200);
        assert_eq!(srv.post(&path, &analyst, &answers).await.status, 200);
        let unknown = json!({"answers": {"corse": "x"}});
        assert_eq!(srv.post(&path, &analyst, &unknown).await.status, 400);
        let doc = format!("/api/reports/{id}/document?stage=early");
        let r = srv.get(&doc, &viewer).await;
        assert_eq!(r.status, 200);
        assert!(r
            .text
            .contains("They guessed &lt;b&gt;passwords&lt;/b&gt;."));
        assert!(r.text.contains("Not answered yet."));
        assert_eq!(srv.get(&format!("{doc}x"), &viewer).await.status, 400);

        let path = format!("/api/reports/{id}/sent");
        let sent = json!({"stage": "early", "reference": "NCSC-42"});
        assert_ne!(srv.post(&path, &viewer, &sent).await.status, 200);
        let r = srv.post(&path, &analyst, &sent).await;
        assert_eq!(r.status, 200, "{}", r.text);
        assert_eq!(r.json()["next"]["stage"], "notification");
        // What was sent stays what it was.
        let later = json!({"answers": {"course": "It was worse."}});
        srv.post(&format!("/api/reports/{id}/answers"), &analyst, &later)
            .await;
        let text = srv.get(&doc, &viewer).await.text;
        assert!(text.contains("They guessed") && text.contains("NCSC-42"));
        let next = doc.replace("early", "notification") + "&format=markdown";
        let text = srv.get(&next, &viewer).await.text;
        assert!(text.contains("It was worse."), "{text}");

        // A case with a report survives the pruning of old cases.
        let gone = srv
            .state
            .store
            .state
            .delete_cases(std::slice::from_ref(&c.id))
            .unwrap();
        assert_eq!(gone, 0);

        let path = format!("/api/reports/{id}/withdraw");
        let none = json!({"reason": " "});
        assert_eq!(srv.post(&path, &analyst, &none).await.status, 400);
        let why = json!({"reason": "below the threshold"});
        assert_eq!(srv.post(&path, &analyst, &why).await.status, 200);
        let list = srv
            .get(&format!("/api/reports?case_id={}", c.id), &viewer)
            .await
            .json();
        assert!(list["reports"][0]["next"].is_null());
        assert_eq!(srv.post(&path, &analyst, &why).await.status, 400);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_case_can_be_taken_out_as_a_document() {
        let srv = Server::start(Setup {
            tokens: vec![("anna", Role::Analyst, "act")],
            ..Default::default()
        })
        .await;
        let analyst = [("authorization", "Bearer act")];
        let c = case();
        srv.state.store.state.put_case(&c).unwrap();
        let decide = json!({"disposition": "malicious", "narrative": "A botnet.", "resolve": true});
        srv.post(&format!("/api/cases/{}/decision", c.id), &analyst, &decide)
            .await;
        let r = srv
            .get(&format!("/api/cases/{}/document", c.id), &analyst)
            .await;
        assert_eq!(r.status, 200);
        for said in [
            "SSH brute force on web-1",
            "anna decided malicious",
            "A botnet.",
        ] {
            assert!(r.text.contains(said), "{said}: {}", r.text);
        }
        assert!(!r.text.contains("<script"), "a log line is text");
        let none = srv.get("/api/cases/no/document", &analyst).await;
        assert_eq!(none.status, 404);
        assert_eq!(
            srv.get(&format!("/api/cases/{}/document", c.id), &[])
                .await
                .status,
            401
        );
    }
}
