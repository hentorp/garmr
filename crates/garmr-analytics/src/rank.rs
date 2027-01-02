// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The suggested reading order of the case queue.
//!
//! When more cases open than people read, the order decides what gets seen.
//! Newest first is close to random, and severity alone buries a rare low case
//! under a common high one. This order asks one question the installation can
//! answer from its own history, without labels and without a model: **how often
//! do we see this?** A rule that opens forty cases a day is part of the
//! background. A rule, or a kind of log line, that has hardly been seen is worth
//! a look.
//!
//! Counting has two blind spots, and the order is built around them:
//!
//! - what was there from the start looks normal, so **half of the slots go to
//!   severe cases** whatever the counts say;
//! - a pattern can be repeated until it looks normal, so what opened during the
//!   last day does not count yet, and **one slot in ten is picked at random**:
//!   the only honest measure of what the order misses.
//!
//! One rule gets at most [`PER_RULE`] slots per list and sitting, so that a flood
//! cannot fill the top of the queue. The module [`slots`] shares them out.
//!
//! The order only ever decides what to read first. It closes nothing, hides
//! nothing, changes no severity, and is not an input to entity risk.
//!
//! `garmr learn rank` replays this same code on the cases an installation has, to
//! tell whether it would have shown the incidents sooner.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use garmr_core::{
    current_decision, current_outcome, AnalystDecision, Case, CaseState, Disposition,
    IncidentOutcome, KnownActivity, SeverityBand,
};

use crate::kind::kind;

pub mod slots;

use slots::{ticket, Read, ReadingOrder, Sitting, Waiting};

/// How far back the counts reach.
pub const HISTORY_DAYS: i64 = 14;
/// What opened this recently is not history yet: an attacker must not be able to
/// make a pattern look ordinary on the day of the attack.
pub const LAG_HOURS: i64 = 24;
/// With fewer cases than this behind it, "never seen before" says nothing, and
/// the order falls back to severity.
pub const MIN_HISTORY: usize = 20;
/// The slots are shared out over what one person reads in one go.
pub const SITTING: usize = 30;
/// At most this many cases of one rule per list and sitting, more only when there
/// is nothing else to show.
pub const PER_RULE: usize = 3;
/// One slot in this many is a random pick.
pub const RANDOM_ONE_IN: usize = 10;

/// A rule, and a kind of line under that rule, as [`Kinds`] numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Kind {
    pub rule: u32,
    /// No two rules share a number here.
    pub line: u32,
}

/// Numbers the kinds of case. The line that opened a case never changes, so each one
/// is masked once and not every time that somebody looks at the queue.
#[derive(Debug, Default)]
pub struct Kinds {
    rules: HashMap<String, u32>,
    lines: HashMap<(u32, String), u32>,
    of_case: HashMap<String, Kind>,
}

impl Kinds {
    pub fn of(&mut self, case: &Case) -> Kind {
        if let Some(kind) = self.of_case.get(&case.id) {
            return *kind;
        }
        let (rule, line) = kind(case);
        let next = self.rules.len() as u32;
        let rule = *self.rules.entry(rule.to_string()).or_insert(next);
        let next = self.lines.len() as u32;
        let line = *self.lines.entry((rule, line)).or_insert(next);
        let kind = Kind { rule, line };
        self.of_case.insert(case.id.clone(), kind);
        kind
    }

    /// How many cases it knows.
    pub fn cases(&self) -> usize {
        self.of_case.len()
    }
}

/// The cases held to be malicious or suspicious: by the sealed outcome, else by the
/// analyst's decision, else by the agent's own verdict.
pub fn adverse_cases(
    cases: &[Case],
    outcomes: &[IncidentOutcome],
    decisions: &[AnalystDecision],
) -> HashSet<String> {
    let mut judged: HashMap<&str, Disposition> = HashMap::new();
    for case in cases {
        if let Some(verdict) = &case.verdict {
            judged.insert(&case.id, verdict.disposition);
        }
    }
    let mut by_case: HashMap<&str, Vec<AnalystDecision>> = HashMap::new();
    for d in decisions {
        by_case.entry(&d.case_id).or_default().push(d.clone());
    }
    for (id, decisions) in &by_case {
        if let Some(d) = current_decision(decisions) {
            judged.insert(id, d.disposition);
        }
    }
    let mut by_case: HashMap<&str, Vec<IncidentOutcome>> = HashMap::new();
    for o in outcomes {
        if let Some(id) = o.case_id.as_deref() {
            by_case.entry(id).or_default().push(o.clone());
        }
    }
    for (id, outcomes) in &by_case {
        if let Some(o) = current_outcome(outcomes) {
            judged.insert(id, o.disposition);
        }
    }
    judged
        .into_iter()
        .filter(|(_, d)| matches!(d, Disposition::Malicious | Disposition::Suspicious))
        .map(|(id, _)| id.to_string())
        .collect()
}

/// What the installation has seen: how many cases each rule has opened, and how many
/// of them had each kind of line.
#[derive(Debug, Default, Clone)]
pub struct History {
    total: usize,
    by_rule: Vec<usize>,
    by_line: Vec<usize>,
}

impl History {
    /// Count `cases`, as seen at `now`. Cases in `adverse` are left out: an attack
    /// that was dealt with must not make the next one look ordinary.
    pub fn of<'a>(
        cases: impl IntoIterator<Item = &'a Case>,
        kinds: &mut Kinds,
        adverse: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Self {
        let (from, to) = Self::window(now);
        let mut history = Self::default();
        for case in cases {
            if (from..=to).contains(&case.opened_at) && !adverse.contains(&case.id) {
                history.count(kinds.of(case));
            }
        }
        history
    }

    /// The first and the last opening time that count at `now`.
    pub fn window(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
        let to = now - Duration::hours(LAG_HOURS);
        (to - Duration::days(HISTORY_DAYS), to)
    }

    pub fn count(&mut self, kind: Kind) {
        for (counts, at) in [
            (&mut self.by_rule, kind.rule as usize),
            (&mut self.by_line, kind.line as usize),
        ] {
            if counts.len() <= at {
                counts.resize(at + 1, 0);
            }
            counts[at] += 1;
        }
        self.total += 1;
    }

    /// How many cases the counts rest on.
    pub fn len(&self) -> usize {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Is there enough behind the counts to order by them?
    pub fn is_enough(&self) -> bool {
        self.total >= MIN_HISTORY
    }

    /// Cases of this rule, and those of them with this kind of line.
    pub fn seen(&self, kind: Kind) -> (usize, usize) {
        let count = |counts: &[usize], at: u32| counts.get(at as usize).copied().unwrap_or(0);
        (
            count(&self.by_rule, kind.rule),
            count(&self.by_line, kind.line),
        )
    }

    /// Low is rare. How unlikely the rule is plus how unlikely the line is would be
    /// `-ln((rule + 1/2) / (n + 1)) - ln((line + 1/2) / (n + 1))`, where the half keeps
    /// "never" finite. `n` is the same for all cases, so this product sorts them alike.
    pub fn commonness(&self, kind: Kind) -> u64 {
        let (rule, line) = self.seen(kind);
        (2 * rule as u64 + 1) * (2 * line as u64 + 1)
    }
}

/// Why a case has the place it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    /// A slot kept for severe cases.
    Severe,
    /// Unusual in this installation's own history.
    Unusual,
    /// A random pick.
    Random,
    /// Matches a note about known activity. Last, never hidden.
    Known,
}

/// One case's place in the suggested order.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Placed {
    #[serde(skip)]
    pub case_id: String,
    /// 1 is the case to read first.
    pub place: usize,
    pub lane: Lane,
    /// What put it there, for the person who reads the queue.
    pub reasons: Vec<String>,
}

/// Order the open cases in `cases`. The closed ones have no place, but those that
/// people closed tell how far they have come.
pub fn suggest(
    cases: &[Case],
    kinds: &mut Kinds,
    history: &History,
    notes: &[KnownActivity],
    now: DateTime<Utc>,
) -> Vec<Placed> {
    let mut queue: Vec<&Case> = Vec::new();
    let mut known: Vec<(&Case, String)> = Vec::new();
    let mut read: Vec<Read> = Vec::new();
    for case in cases {
        let note = notes.iter().find(|n| n.covers(case, now));
        match (case.state, note) {
            (CaseState::Closed, Some(_)) => {}
            (CaseState::Closed, None) => read.extend(case.closed_by_person().map(|at| Read {
                at,
                kind: kinds.of(case),
                severe: is_severe(case),
            })),
            (_, Some(note)) => known.push((case, note.describe())),
            (_, None) => queue.push(case),
        }
    }
    read.sort_by_key(|r| r.at);
    // Of two that are alike in everything else, the lower id goes first.
    queue.sort_by(|a, b| a.id.cmp(&b.id));
    let waiting: Vec<Waiting> = queue
        .iter()
        .map(|case| Waiting {
            kind: kinds.of(case),
            band: SeverityBand::from_level(&case.trigger.level),
            severe: is_severe(case),
            opened_at: case.opened_at,
            ticket: ticket(&case.id),
        })
        .collect();
    let order = ReadingOrder::new(&waiting, history, Sitting::after(&read, now), now);

    known.sort_by_key(|(case, _)| Reverse(case.opened_at));
    let placed = order.map(|(i, lane)| {
        let reasons = reasons(queue[i], waiting[i].kind, lane, history);
        (queue[i], lane, reasons)
    });
    placed
        .chain(
            known
                .into_iter()
                .map(|(case, note)| (case, Lane::Known, vec![note])),
        )
        .enumerate()
        .map(|(i, (case, lane, reasons))| Placed {
            case_id: case.id.clone(),
            place: i + 1,
            lane,
            reasons,
        })
        .collect()
}

fn is_severe(case: &Case) -> bool {
    SeverityBand::from_level(&case.trigger.level) >= SeverityBand::High
        || is_overdue(case)
        || warns_of_injection(case)
        || is_escalated(case)
}

fn is_overdue(case: &Case) -> bool {
    case.tags.iter().any(|t| t.starts_with("sla:"))
}

fn warns_of_injection(case: &Case) -> bool {
    case.transcript.iter().any(|t| t.actor == "injection")
}

fn is_escalated(case: &Case) -> bool {
    match case.state {
        CaseState::Escalated => true,
        // Closing it has overwritten the state, but not why the agent escalated it.
        CaseState::Closed => case
            .verdict
            .as_ref()
            .is_some_and(|v| v.disposition == Disposition::Malicious),
        _ => false,
    }
}

fn reasons(case: &Case, kind: Kind, lane: Lane, history: &History) -> Vec<String> {
    let mut reasons = Vec::new();
    if lane == Lane::Random {
        reasons.push("Picked at random, to show what the order misses".into());
    }
    if is_escalated(case) {
        reasons.push("The agent escalated it".into());
    }
    if SeverityBand::from_level(&case.trigger.level) >= SeverityBand::High {
        reasons.push(format!("The rule's level is {}", case.trigger.level));
    }
    if is_overdue(case) {
        reasons.push("It has passed its deadline".into());
    }
    if warns_of_injection(case) {
        reasons.push("The log text tries to give the agent instructions".into());
    }
    if !history.is_enough() {
        reasons.push(format!(
            "Too little history to tell what is unusual ({} of {MIN_HISTORY} cases)",
            history.len()
        ));
        return reasons;
    }
    let days = HISTORY_DAYS;
    reasons.push(match history.seen(kind) {
        (0, _) => format!("This rule opened no case in the {days} days up to yesterday"),
        (n, 0) => format!(
            "A kind of line this rule had not seen in the {days} days up to yesterday ({} before)",
            cases(n)
        ),
        (n, same) => format!(
            "This rule opened {} in the {days} days up to yesterday, {same} with the same kind of line",
            cases(n)
        ),
    });
    reasons
}

fn cases(n: usize) -> String {
    if n == 1 {
        "1 case".into()
    } else {
        format!("{n} cases")
    }
}

/// The open cases in `cases` by the level of their rule, then newest first: what a
/// console that sorts on severity shows.
pub fn by_severity(cases: &[Case]) -> Vec<&Case> {
    let mut order: Vec<&Case> = cases
        .iter()
        .filter(|c| c.state != CaseState::Closed)
        .collect();
    order.sort_by_key(|c| {
        let band = SeverityBand::from_level(&c.trigger.level);
        Reverse((band, c.opened_at, c.id.clone()))
    });
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use garmr_core::{Detection, Event};

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    /// A case that opened `hours_ago`.
    fn case(rule: &str, level: &str, message: &str, hours_ago: i64) -> Case {
        let at = now() - Duration::hours(hours_ago);
        Case::open(Detection {
            rule_id: rule.into(),
            rule_title: rule.into(),
            level: level.into(),
            attack: vec![],
            event: Event {
                ts: at,
                host: "web-1.corp.example".into(),
                service: "sshd".into(),
                source: "journald".into(),
                environment: "test".into(),
                severity: "warning".into(),
                log_type: "system".into(),
                message: message.into(),
                fields: [
                    ("user".to_string(), "alice".to_string()),
                    ("src_ip".to_string(), "198.51.100.7".to_string()),
                ]
                .into(),
            },
            observed_at: at,
            realert_secs: None,
        })
    }

    /// Twelve days in which `noise` opened a case every hour.
    fn noisy_days() -> Vec<Case> {
        (25..25 + 12 * 24)
            .map(|h| case("noise", "medium", "connection reset by 10.0.0.1", h))
            .collect()
    }

    /// The order of `open` after `past`, for somebody who has read nothing.
    fn order_after(past: &[Case], open: &[Case]) -> Vec<Placed> {
        let mut kinds = Kinds::default();
        let history = History::of(past, &mut kinds, &HashSet::new(), now());
        suggest(open, &mut kinds, &history, &[], now())
    }

    fn place(order: &[Placed], case: &Case) -> usize {
        order.iter().find(|p| p.case_id == case.id).unwrap().place
    }

    #[test]
    fn a_rare_case_comes_before_the_background() {
        let past = noisy_days();
        let mut open: Vec<Case> = (0..40)
            .map(|_| case("noise", "medium", "connection reset by 10.0.0.9", 1))
            .collect();
        // The oldest case in the queue: newest first would show it last.
        let rare = case("new-admin", "medium", "user added to group wheel", 20);
        open.push(rare.clone());
        let order = order_after(&past, &open);
        assert_eq!(order.len(), open.len());
        assert_eq!(place(&order, &rare), 1);
        assert_eq!(order[0].lane, Lane::Unusual);
        assert_eq!(
            order[0].reasons,
            ["This rule opened no case in the 14 days up to yesterday"]
        );
    }

    #[test]
    fn half_of_the_slots_go_to_severe_cases_however_common_they_are() {
        // An attack that was there from the start: its rule is the most common one.
        let past: Vec<Case> = (25..25 + 12 * 24)
            .map(|h| case("tunnel", "high", "long query", h))
            .collect();
        let mut open: Vec<Case> = (0..50)
            .map(|i| case(&format!("rare-{i}"), "low", "something", 2))
            .collect();
        open.push(case("tunnel", "high", "long query", 3));
        let order = order_after(&past, &open);
        assert_eq!(order[0].lane, Lane::Severe);
        assert_eq!(place(&order, &open[50]), 1);
    }

    #[test]
    fn a_flood_of_one_rule_does_not_fill_a_sitting() {
        let past = noisy_days();
        let mut open: Vec<Case> = (0..200)
            .map(|i| case("flood", "medium", &format!("odd thing {i}"), 1))
            .collect();
        let others: Vec<Case> = (0..20)
            .map(|i| case(&format!("other-{i}"), "medium", "x", 2))
            .collect();
        // Seen now and then, so the flood alone is the rarest.
        let past: Vec<Case> = past
            .into_iter()
            .chain(others.iter().map(|c| {
                let mut c = c.clone();
                c.opened_at = now() - Duration::hours(100);
                c
            }))
            .collect();
        open.extend(others.iter().cloned());
        let order = order_after(&past, &open);
        let first: Vec<&Placed> = order.iter().take(SITTING).collect();
        for other in &others {
            assert!(
                first.iter().any(|p| p.case_id == other.id),
                "every other case fits in the first sitting"
            );
        }
    }

    #[test]
    fn one_slot_in_ten_is_random_and_stays_put_all_day() {
        let past = noisy_days();
        let open: Vec<Case> = (0..300)
            .map(|i| {
                case(
                    &format!("r{}", i % 40),
                    if i % 3 == 0 { "high" } else { "low" },
                    "x",
                    1 + i % 20,
                )
            })
            .collect();
        let order = order_after(&past, &open);
        let random: Vec<usize> = order[..SITTING]
            .iter()
            .filter(|p| p.lane == Lane::Random)
            .map(|p| p.place)
            .collect();
        assert_eq!(random, [10, 20, 30]);
        let again = order_after(&past, &open);
        let ids = |o: &[Placed]| o.iter().map(|p| p.case_id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&order), ids(&again));
        // Every case has exactly one place.
        let unique: HashSet<String> = ids(&order).into_iter().collect();
        assert_eq!(unique.len(), open.len());
    }

    #[test]
    fn a_pattern_repeated_today_does_not_become_ordinary() {
        let mut past = noisy_days();
        past.extend((0..500).map(|_| case("planted", "low", "x", 2)));
        let attack = case("planted", "low", "x", 1);
        let noise = case("noise", "low", "connection reset by 10.0.0.1", 1);
        let order = order_after(&past, &[noise, attack.clone()]);
        assert_eq!(place(&order, &attack), 1);
    }

    #[test]
    fn a_confirmed_attack_is_not_history() {
        let mut past = noisy_days();
        let old: Vec<Case> = (30..60).map(|h| case("attack", "low", "x", h)).collect();
        let adverse: HashSet<String> = old.iter().map(|c| c.id.clone()).collect();
        past.extend(old);
        let mut kinds = Kinds::default();
        let history = History::of(&past, &mut kinds, &adverse, now());
        assert_eq!(history.len(), 12 * 24);
        let next = kinds.of(&case("attack", "low", "x", 1));
        assert_eq!(history.seen(next), (0, 0));
    }

    #[test]
    fn with_too_little_history_the_order_is_by_severity() {
        let open = [
            case("a", "low", "x", 1),
            case("b", "critical", "x", 9),
            case("c", "medium", "x", 2),
        ];
        let order = order_after(&[], &open);
        let places: Vec<usize> = open.iter().map(|c| place(&order, c)).collect();
        assert_eq!(places, [3, 1, 2]);
        assert!(order[2].reasons[0].contains("Too little history"));
    }

    #[test]
    fn rules_named_after_what_they_found_count_as_one() {
        let found = |n: i64, hours_ago| {
            let rule = format!("garmr-anomaly-new-template-{n:x}");
            case(&rule, "medium", &format!("odd {n}"), hours_ago)
        };
        let past: Vec<Case> = (25..25 + 12 * 24).map(|h| found(h, h)).collect();
        let mut kinds = Kinds::default();
        let history = History::of(&past, &mut kinds, &HashSet::new(), now());
        assert_eq!(history.seen(kinds.of(&found(7, 1))), (12 * 24, 12 * 24));
    }

    /// Two hundred open cases of forty rules, a third of them severe.
    fn busy_queue() -> Vec<Case> {
        (0..200)
            .map(|i| {
                let level = if i % 3 == 0 { "high" } else { "low" };
                case(&format!("r{}", i % 40), level, "x", 1 + i % 20)
            })
            .collect()
    }

    fn close(case: &mut Case, minutes_ago: i64) {
        let at = now() - Duration::minutes(minutes_ago);
        case.state = CaseState::Closed;
        case.transcript.push(garmr_core::TranscriptEntry {
            at,
            actor: "analyst:ann".into(),
            detail: "closed".into(),
            entry_id: format!("closed:{}", at.timestamp_micros()),
        });
    }

    #[test]
    fn closing_the_top_case_again_and_again_is_reading_down_the_list() {
        let past = noisy_days();
        let mut open = busy_queue();
        let list: Vec<(String, Lane)> = order_after(&past, &open)
            .into_iter()
            .map(|p| (p.case_id, p.lane))
            .collect();
        let mut one_at_a_time = Vec::new();
        for n in 0..75 {
            let top = order_after(&past, &open).swap_remove(0);
            let case = open.iter_mut().find(|c| c.id == top.case_id).unwrap();
            close(case, 100 - n);
            one_at_a_time.push((top.case_id, top.lane));
        }
        assert_eq!(one_at_a_time, list[..75]);
        let severe = |c: &&Case| c.state == CaseState::Closed && c.trigger.level == "high";
        let severe = open.iter().filter(severe).count();
        assert!((35..=40).contains(&severe), "{severe} of 75 were severe");
    }

    #[test]
    fn what_the_agent_closed_uses_up_no_slot() {
        let past = noisy_days();
        let mut open = busy_queue();
        let before = order_after(&past, &open);
        let first = before[0].case_id.clone();
        let case = open.iter_mut().find(|c| c.id == first).unwrap();
        case.state = CaseState::Closed;
        assert_eq!(order_after(&past, &open)[0].lane, Lane::Severe);
        let case = open.iter_mut().find(|c| c.id == first).unwrap();
        close(case, 1);
        let after = order_after(&past, &open);
        assert_eq!(after[0].lane, Lane::Unusual);
        assert_eq!(after[0].case_id, before[1].case_id);
    }

    #[test]
    fn a_rule_is_not_held_back_for_days() {
        let past = noisy_days();
        // The agent was wrong about these, and a person has closed them: three of one rule.
        let mut cases: Vec<Case> = (0..3)
            .map(|_| case("malware", "critical", "x", 9))
            .collect();
        let fourth = case("malware", "critical", "x", 1);
        cases.push(fourth.clone());
        cases.extend((0..3).map(|i| case(&format!("other-{i}"), "high", "x", 1)));
        for c in &mut cases[..3] {
            close(c, 60);
        }
        // One list, as nothing else is open: the others of it go first.
        assert_eq!(place(&order_after(&past, &cases), &fourth), 4);
        for c in &mut cases[..3] {
            c.transcript.clear();
            close(c, 25 * 60);
        }
        assert_eq!(place(&order_after(&past, &cases), &fourth), 1);
    }

    #[test]
    fn known_activity_goes_last_and_says_why() {
        let scan = case("scan", "critical", "port scan", 1);
        let mut elsewhere = scan.clone();
        elsewhere.id = "elsewhere".into();
        elsewhere
            .trigger
            .event
            .fields
            .insert("src_ip".into(), "203.0.113.9".into());
        let noise = case("noise", "low", "x", 1);
        let note = KnownActivity {
            id: "n1".into(),
            rule_id: "scan".into(),
            source: "198.51.100.7".into(),
            reason: "the approved scanner".into(),
            owner: "alice".into(),
            created_by: "bob".into(),
            created_at: now() - Duration::days(1),
            expires_at: now() + Duration::days(30),
        };
        let open = [scan.clone(), noise, elsewhere.clone()];
        let order_at = |now| {
            let (mut kinds, history) = (Kinds::default(), History::default());
            suggest(
                &open,
                &mut kinds,
                &history,
                std::slice::from_ref(&note),
                now,
            )
        };
        let order = order_at(now());
        assert_eq!(place(&order, &scan), 3);
        assert_eq!(order[2].lane, Lane::Known);
        assert!(order[2].reasons[0].contains("the approved scanner"));
        assert!(order[2].reasons[0].contains("alice"));
        assert_eq!(place(&order, &elsewhere), 1, "the note names one address");

        let later = note.expires_at + Duration::seconds(1);
        let order = order_at(later);
        assert!(order.iter().all(|p| p.lane != Lane::Known), "it expires");
    }

    #[test]
    fn closed_cases_have_no_place() {
        let mut closed = case("a", "high", "x", 1);
        closed.state = CaseState::Closed;
        assert!(order_after(&[], &[closed]).is_empty());
    }
}
