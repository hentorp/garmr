// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The case queue: which cases wait, in which order, and the notes about known
//! activity that move a case to the end of it.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use garmr_analytics::rank::{self, History, Kinds, Placed};
use garmr_core::{Case, CaseState, KnownActivity, KNOWN_ACTIVITY_MAX_DAYS};

use super::auth::check_analyst;
use super::*;

/// What the suggested order rests on, kept between two looks at the queue.
#[derive(Clone, Default)]
pub(super) struct RankHistory(Arc<Mutex<Held>>);

#[derive(Default)]
struct Held {
    kinds: Kinds,
    /// The counts cover two weeks and leave out the last day, so they hardly move
    /// while a console polls the queue.
    counted: Option<(Instant, History)>,
}

const RANK_HISTORY_TTL: Duration = Duration::from_secs(300);

/// The suggested order, and how many cases it rests on.
struct Suggested {
    order: Vec<Placed>,
    history: usize,
    enough: bool,
}

impl RankHistory {
    fn suggest(
        &self,
        store: &Store,
        cases: &[Case],
        now: chrono::DateTime<chrono::Utc>,
    ) -> garmr_core::Result<Suggested> {
        let notes = store.state.list_known_activity()?;
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Pruned cases leave their kinds behind.
        if held.kinds.cases() > 2 * cases.len() + 1_000 {
            *held = Held::default();
        }
        let Held { kinds, counted } = &mut *held;
        let (_, history) = match counted.take() {
            Some(fresh) if fresh.0.elapsed() < RANK_HISTORY_TTL => counted.insert(fresh),
            _ => {
                let adverse = rank::adverse_cases(
                    cases,
                    &store.state.list_incident_outcomes()?,
                    &store.state.list_decisions()?,
                );
                let history = History::of(cases, kinds, &adverse, now);
                counted.insert((Instant::now(), history))
            }
        };
        Ok(Suggested {
            order: rank::suggest(cases, kinds, history, &notes, now),
            history: history.len(),
            enough: history.is_enough(),
        })
    }
}

/// The `state` filter of the queue: one state, or everything still open.
#[derive(Debug, PartialEq)]
enum StateFilter {
    Open,
    Is(CaseState),
}

impl StateFilter {
    /// A name nobody knows is an error, not an empty list: a filter that silently
    /// matches nothing reads as "no cases are waiting".
    fn parse(s: &str) -> Result<Self, String> {
        if s.eq_ignore_ascii_case("open") {
            return Ok(Self::Open);
        }
        CaseState::parse(s).map(Self::Is).ok_or_else(|| {
            let names = CaseState::ALL.map(CaseState::as_str).join(", ");
            format!("unknown case state {s:?} — use open or one of {names}")
        })
    }

    fn matches(&self, state: CaseState) -> bool {
        match self {
            Self::Open => state != CaseState::Closed,
            Self::Is(wanted) => state == *wanted,
        }
    }
}

/// The `order` of the queue.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Order {
    Newest,
    Severity,
    Suggested,
}

impl Order {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "" | "newest" => Ok(Self::Newest),
            "severity" => Ok(Self::Severity),
            "suggested" => Ok(Self::Suggested),
            other => Err(format!(
                "unknown order {other:?} — use newest, severity or suggested"
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Severity => "severity",
            Self::Suggested => "suggested",
        }
    }
}

/// Sort `cases` by their place in `order`, with the cases that have none (the
/// closed ones) last and otherwise left as they are.
fn sort_by_place<'a>(cases: &mut [Case], order: impl Iterator<Item = &'a str>) {
    let places: HashMap<&str, usize> = order.zip(0..).collect();
    cases.sort_by_key(|c| places.get(c.id.as_str()).copied().unwrap_or(usize::MAX));
}

/// GET /api/cases — the triage cases. `?order=newest` (the default), `severity`,
/// or `suggested`, which puts what is unusual here first and says why.
pub(super) async fn cases(
    State(st): State<ApiState>,
    Query(p): Query<HashMap<String, String>>,
) -> ApiResult {
    let mut order = Order::parse(p.get("order").map_or("", String::as_str)).map_err(bad)?;
    let wanted = p
        .get("state")
        .filter(|s| !s.is_empty())
        .map(|s| StateFilter::parse(s))
        .transpose()
        .map_err(bad)?;
    let now = chrono::Utc::now();
    let mut cases = st.store.state.list_cases().map_err(oops)?;

    // Before the filters: a case keeps its place in the whole queue, whoever
    // looks at which part of it.
    let mut placed: HashMap<String, Placed> = HashMap::new();
    let mut rank_history = None;
    match order {
        Order::Newest => {}
        Order::Severity => {
            let ids: Vec<String> = rank::by_severity(&cases)
                .into_iter()
                .map(|c| c.id.clone())
                .collect();
            sort_by_place(&mut cases, ids.iter().map(String::as_str));
        }
        Order::Suggested => match st.rank_history.suggest(&st.store, &cases, now) {
            Ok(suggested) => {
                let order = suggested.order;
                sort_by_place(&mut cases, order.iter().map(|p| p.case_id.as_str()));
                placed = order.into_iter().map(|p| (p.case_id.clone(), p)).collect();
                rank_history = Some(json!({
                    "cases": suggested.history,
                    "days": rank::HISTORY_DAYS,
                    "enough": suggested.enough,
                }));
            }
            // The queue must open whatever happens to the order.
            Err(e) => {
                tracing::warn!(error = %e, "suggested order unavailable — newest first");
                order = Order::Newest;
            }
        },
    }

    // Queue filters (2.9): exact matches, applied server-side so a two-analyst
    // queue ("mine", "unassigned", "tagged escalation") is one request, not a
    // client-side scan of everything.
    if let Some(a) = p.get("assignee") {
        match a.as_str() {
            // The queue's third lane: nobody's yet.
            "" | "(unassigned)" => cases.retain(|c| c.assignee.is_none()),
            a => cases.retain(|c| c.assignee.as_deref() == Some(a)),
        }
    }
    if let Some(t) = p.get("tag") {
        let t = t.to_lowercase();
        cases.retain(|c| c.tags.contains(&t));
    }
    if let Some(wanted) = wanted {
        cases.retain(|c| wanted.matches(c.state));
    }

    // With SLAs configured, each case carries its computed clock position —
    // computed at read time, never stored, so the numbers cannot go stale.
    let sla_cfg = &st.cfg.cases.sla;
    let rows: Vec<Value> = cases
        .iter()
        .map(|c| {
            let mut v = serde_json::to_value(c).unwrap_or_default();
            if let Some(obj) = v.as_object_mut() {
                if let Some(sla) = garmr_core::sla::sla_status(c, sla_cfg, now) {
                    obj.insert("sla".into(), json!(sla));
                }
                if let Some(place) = placed.get(&c.id) {
                    obj.insert("rank".into(), json!(place));
                }
            }
            v
        })
        .collect();
    let mut page = Page::from_query(&p).envelope("cases", rows);
    page["order"] = json!(order.as_str());
    if let Some(history) = rank_history {
        page["rank_history"] = history;
    }
    Ok(Json(page))
}

// ---- Known activity ---------------------------------------------------------

/// GET /api/known-activity — the notes, expired ones included.
pub(super) async fn known_activity(
    State(st): State<ApiState>,
    Query(p): Query<HashMap<String, String>>,
) -> ApiResult {
    let now = chrono::Utc::now();
    let notes: Vec<Value> = st
        .store
        .state
        .list_known_activity()
        .map_err(oops)?
        .into_iter()
        .map(|n| {
            let active = now < n.expires_at;
            let mut v = json!(n);
            v["active"] = json!(active);
            v
        })
        .collect();
    Ok(Json(Page::from_query(&p).envelope("known_activity", notes)))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KnownActivityReq {
    /// What the activity is, in words the next person understands.
    pub reason: String,
    /// Who answers for it. Left out, it is whoever writes the note.
    #[serde(default)]
    pub owner: String,
    pub days: i64,
}

/// Build the note that `req` asks for about `case`, or say what is wrong with it.
fn note_for(
    case: &Case,
    req: KnownActivityReq,
    who: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<KnownActivity, String> {
    let text = |label: &str, s: &str, max: usize| {
        let s = s.trim();
        if s.len() > max {
            return Err(format!("{label} too long (> {max} bytes)"));
        }
        Ok(s.to_string())
    };
    let reason = text("reason", &req.reason, 512)?;
    if reason.is_empty() {
        return Err("say what the activity is".into());
    }
    let owner = text("owner", &req.owner, 128)?;
    if !(1..=KNOWN_ACTIVITY_MAX_DAYS).contains(&req.days) {
        return Err(format!(
            "a note lasts between 1 and {KNOWN_ACTIVITY_MAX_DAYS} days"
        ));
    }
    let Some(source) = case.trigger.event.src_ip().filter(|ip| !ip.is_empty()) else {
        // Narrowing it to the rule or the host instead would also cover whoever
        // attacks that host next.
        return Err(
            "this case has no source address, and a note must name one — close the case instead"
                .into(),
        );
    };
    Ok(KnownActivity {
        id: uuid::Uuid::new_v4().to_string(),
        rule_id: case.trigger.rule_id.clone(),
        source: source.to_string(),
        reason,
        owner: if owner.is_empty() {
            who.to_string()
        } else {
            owner
        },
        created_by: who.to_string(),
        created_at: now,
        expires_at: now + chrono::Duration::days(req.days),
    })
}

/// POST /api/cases/{id}/known-activity — note that this rule, from this case's
/// source address, is expected. The case itself is left as it is.
pub(super) async fn add_known_activity(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(case_id): Path<String>,
    Json(req): Json<KnownActivityReq>,
) -> ApiResult {
    let who = check_analyst(&st, &headers)?;
    let case = st
        .store
        .state
        .get_case(&case_id)
        .map_err(oops)?
        .ok_or_else(|| not_found("no such case"))?;
    let note = note_for(&case, req, &who.user, chrono::Utc::now()).map_err(bad)?;
    st.record_decision(
        &who,
        garmr_audit::action::KNOWN_ACTIVITY_ADD,
        "known_activity",
        Some(&note.id),
        Some(&format!(
            "rule={} source={} until={}",
            note.rule_id,
            note.source,
            note.expires_at.format("%Y-%m-%d")
        )),
    )?;
    st.store.state.put_known_activity(&note).map_err(oops)?;
    Ok(Json(json!({ "known_activity": note })))
}

/// POST /api/known-activity/{id}/remove
pub(super) async fn remove_known_activity(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let who = check_analyst(&st, &headers)?;
    let exists = st
        .store
        .state
        .list_known_activity()
        .map_err(oops)?
        .iter()
        .any(|n| n.id == id);
    if !exists {
        return Err(not_found("no such note"));
    }
    st.record_decision(
        &who,
        garmr_audit::action::KNOWN_ACTIVITY_REMOVE,
        "known_activity",
        Some(&id),
        None,
    )?;
    let removed = st.store.state.remove_known_activity(&id).map_err(oops)?;
    Ok(Json(json!({ "removed": removed })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use garmr_core::{Detection, Event};

    #[test]
    fn the_state_filter_reads_every_state_by_its_own_name() {
        for state in CaseState::ALL {
            let wire = serde_json::to_value(state).unwrap();
            assert_eq!(wire, state.as_str(), "the API's own name for it");
            let filter = StateFilter::parse(state.as_str()).unwrap();
            for other in CaseState::ALL {
                assert_eq!(filter.matches(other), other == state);
            }
        }
        // Older links carry the Rust name.
        assert_eq!(
            StateFilter::parse("NeedsHuman").unwrap(),
            StateFilter::Is(CaseState::NeedsHuman)
        );
        let open = StateFilter::parse("open").unwrap();
        assert!(!open.matches(CaseState::Closed));
        assert!(open.matches(CaseState::Triaged));
        assert!(StateFilter::parse("waiting")
            .unwrap_err()
            .contains("needs_human"));
    }

    fn case(src_ip: Option<&str>) -> Case {
        let now = chrono::Utc::now();
        Case::open(Detection {
            rule_id: "scan".into(),
            rule_title: "t".into(),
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
                message: "m".into(),
                fields: src_ip
                    .map(|ip| ("src_ip".to_string(), ip.to_string()))
                    .into_iter()
                    .collect(),
            },
            observed_at: now,
            realert_secs: None,
        })
    }

    /// The way through the queue as an analyst takes it, over the real API.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_case_is_listed_vouched_for_closed_and_reopened() {
        use super::testkit::{Server, Setup};
        use garmr_core::Role;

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
        let state = &srv.state.store.state;
        let (mut a, mut b) = (case(Some("203.0.113.7")), case(Some("203.0.113.8")));
        b.trigger.level = "critical".into();
        b.opened_at -= chrono::Duration::hours(1);
        for c in [&mut a, &mut b] {
            c.state = CaseState::NeedsHuman;
            state.put_case(c).unwrap();
        }
        let list = |query: &'static str| {
            let srv = &srv;
            async move {
                let r = srv.get(&format!("/api/cases{query}"), &viewer).await;
                assert_eq!(r.status, 200, "{}", r.text);
                let v = r.json();
                let cases = v["cases"].as_array().unwrap().clone();
                cases
                    .iter()
                    .map(|c| c["id"].as_str().unwrap().to_string())
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(list("").await, [a.id.clone(), b.id.clone()]);
        assert_eq!(list("?order=severity").await, [b.id.clone(), a.id.clone()]);
        assert_eq!(list("?state=open&order=suggested").await.len(), 2);
        assert_eq!(srv.get("/api/cases?order=luck", &viewer).await.status, 400);

        // Vouching takes an analyst, and puts a name and an end date on it.
        let path = format!("/api/cases/{}/known-activity", a.id);
        let note = json!({"reason": "the scanner", "owner": "IT", "days": 30});
        assert_ne!(srv.post(&path, &viewer, &note).await.status, 200);
        let r = srv.post(&path, &analyst, &note).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let notes = srv.get("/api/known-activity", &viewer).await.json();
        assert_eq!(notes["known_activity"][0]["created_by"], "anna");
        assert_eq!(list("?order=suggested").await.len(), 2, "never hidden");

        // Close it with a decision, and take it back.
        let close = json!({"disposition": "benign", "resolve": true});
        let path = format!("/api/cases/{}/decision", a.id);
        assert_ne!(srv.post(&path, &viewer, &close).await.status, 200);
        let r = srv.post(&path, &analyst, &close).await;
        assert_eq!(r.status, 200, "{}", r.text);
        assert_eq!(r.json()["case"]["state"], "closed");
        assert_eq!(list("?state=open").await, [b.id.clone()]);
        assert_eq!(list("?state=closed").await, [a.id.clone()]);
        let undecided = json!({"disposition": "needs_human", "resolve": true});
        assert_eq!(srv.post(&path, &analyst, &undecided).await.status, 400);
        let nowhere = srv.post("/api/cases/nope/decision", &analyst, &close);
        assert_eq!(nowhere.await.status, 404);

        let path = format!("/api/cases/{}/reopen", a.id);
        let why = json!({"reason": "it came back"});
        assert_ne!(srv.post(&path, &viewer, &why).await.status, 200);
        let r = srv.post(&path, &analyst, &why).await;
        assert_eq!(r.status, 200, "{}", r.text);
        assert_eq!(list("?state=open").await.len(), 2);
        assert_eq!(srv.post(&path, &analyst, &why).await.status, 400, "open");
    }

    /// A case that the list calls overdue says so when it is opened, too.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_overdue_case_is_overdue_in_the_list_and_on_its_page() {
        use super::testkit::{Server, Setup};
        use garmr_core::Role;

        let srv = Server::start(Setup {
            tokens: vec![("vera", Role::Viewer, "view")],
            configure: Some(|cfg| cfg.cases.sla.resolve_minutes = 30),
            ..Default::default()
        })
        .await;
        let viewer = [("authorization", "Bearer view")];
        let mut late = case(Some("203.0.113.7"));
        late.opened_at -= chrono::Duration::hours(1);
        srv.state.store.state.put_case(&late).unwrap();

        let list = srv.get("/api/cases", &viewer).await.json();
        assert_eq!(list["cases"][0]["sla"]["resolve_breached"], true);
        let path = format!("/api/cases/{}", late.id);
        let page = srv.get(&path, &viewer).await;
        assert_eq!(page.status, 200, "{}", page.text);
        assert_eq!(page.json()["sla"], list["cases"][0]["sla"]);
    }

    fn req(reason: &str, owner: &str, days: i64) -> KnownActivityReq {
        KnownActivityReq {
            reason: reason.into(),
            owner: owner.into(),
            days,
        }
    }

    #[test]
    fn a_note_names_one_rule_and_one_address_and_expires() {
        let now = chrono::Utc::now();
        let scan = case(Some("198.51.100.7"));
        let note = note_for(&scan, req(" the weekly scan ", "", 90), "bob", now).unwrap();
        assert!(note.covers(&scan, now));
        assert!(!note.covers(&case(Some("198.51.100.8")), now));
        assert!(!note.covers(&case(None), now));
        assert!(!note.covers(&scan, now + chrono::Duration::days(91)));
        assert_eq!(note.reason, "the weekly scan");
        assert_eq!(
            (note.owner.as_str(), note.created_by.as_str()),
            ("bob", "bob")
        );

        for bad in [
            note_for(&case(None), req("x", "", 90), "bob", now),
            note_for(&scan, req("  ", "", 90), "bob", now),
            note_for(&scan, req("x", "", 0), "bob", now),
            note_for(&scan, req("x", "", 181), "bob", now),
        ] {
            assert!(bad.is_err());
        }
    }

    #[test]
    fn cases_without_a_place_go_last_as_they_were() {
        let mut cases: Vec<Case> = ["a", "b", "c", "d"]
            .map(|id| Case {
                id: id.into(),
                ..case(None)
            })
            .into();
        sort_by_place(&mut cases, ["d", "b"].into_iter());
        let ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["d", "b", "a", "c"]);
    }

    #[test]
    fn an_unknown_order_is_refused() {
        for order in [Order::Newest, Order::Severity, Order::Suggested] {
            assert_eq!(Order::parse(order.as_str()).unwrap(), order);
        }
        assert_eq!(Order::parse("").unwrap(), Order::Newest);
        assert!(Order::parse("best").is_err());
    }
}
