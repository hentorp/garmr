// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use garmr_analytics::rank::{adverse_cases, suggest, SITTING};
use garmr_core::{Detection, Event, Verdict as AgentVerdict};

/// A midnight.
const T0: i64 = 1_790_035_200;

fn at(hours: f64) -> DateTime<Utc> {
    DateTime::from_timestamp(T0 + (hours * 3600.0) as i64, 0).unwrap()
}

/// A medium case on a host of its own, opened this many hours in.
pub(crate) fn case(id: &str, hours: i64) -> Case {
    opened(id, hours as f64)
}

fn opened(id: &str, hours: f64) -> Case {
    let mut c = Case::open(Detection {
        rule_id: "r".into(),
        rule_title: "a rule".into(),
        level: "medium".into(),
        attack: vec![],
        event: Event {
            ts: at(hours),
            host: format!("host-{id}").into(),
            service: "s".into(),
            source: "src".into(),
            environment: "prod".into(),
            severity: "info".into(),
            log_type: "system".into(),
            message: "something happened".into(),
            fields: Default::default(),
        },
        observed_at: at(hours),
        realert_secs: None,
    });
    c.id = id.into();
    c
}

fn with(mut c: Case, rule: &str, level: &str) -> Case {
    c.trigger.rule_id = rule.into();
    c.trigger.level = level.into();
    c
}

fn closed(mut c: Case, hours: f64) -> Case {
    c.state = CaseState::Closed;
    c.state_changed_at = Some(at(hours));
    c
}

fn decision(case_id: &str, disposition: Disposition, hours: f64) -> AnalystDecision {
    let mut d: AnalystDecision = serde_json::from_str("{}").unwrap();
    d.decision_id = format!("d-{case_id}-{hours}");
    d.case_id = case_id.into();
    d.disposition = disposition;
    d.created_at = at(hours);
    d
}

fn outcome(
    case_id: &str,
    disposition: Disposition,
    source: OutcomeSource,
    hours: f64,
) -> IncidentOutcome {
    let mut o: IncidentOutcome = serde_json::from_str("{}").unwrap();
    o.outcome_id = format!("o-{case_id}-{hours}");
    o.case_id = Some(case_id.into());
    o.disposition = disposition;
    o.source = source;
    o.created_at = at(hours);
    o
}

/// Ten cases an hour of one common rule.
fn noise(hours: i64) -> RankInputs {
    let cases = (0..hours * 10)
        .map(|n| {
            with(
                opened(&format!("noise-{n}"), n as f64 / 10.0),
                "noise",
                "low",
            )
        })
        .collect();
    RankInputs {
        cases,
        ..Default::default()
    }
}

/// `noise` with one rare case every 30 hours, which a person found malicious much later.
fn with_incidents(hours: i64, incidents: usize, level: &str) -> RankInputs {
    let mut inputs = noise(hours);
    for n in 0..incidents {
        let id = format!("odd-{n}");
        let c = opened(&id, 54.5 + 30.0 * n as f64);
        inputs.cases.push(with(c, &format!("rule-{n}"), level));
        let judged = decision(&id, Disposition::Malicious, 10_000.0);
        inputs.decisions.push(judged);
    }
    inputs
}

fn policy(per_day: usize) -> RankPolicy {
    RankPolicy {
        per_day,
        days: None,
    }
}

fn replay(inputs: &RankInputs, per_day: usize) -> Replay {
    let report = Queue::new(inputs).report(&policy(per_day)).unwrap();
    report.replay.unwrap()
}

fn wait(incident: &Incident, order: Order) -> &Wait {
    incident.waits.iter().find(|w| w.order == order).unwrap()
}

fn verdicts(r: &Replay) -> Vec<(Order, Verdict)> {
    r.result.iter().map(|c| (c.with, c.verdict)).collect()
}

#[test]
fn a_rare_case_in_a_flood_is_read_at_the_next_sitting() {
    let r = replay(&with_incidents(24 * 5, 1, "low"), 9);
    let incident = &r.incidents[0];
    for order in [Order::Rarest, Order::Suggested] {
        let w = wait(incident, order);
        assert_eq!(w.in_a_day, STARTS);
        assert!(w.hours.unwrap() <= 8.0);
    }
    // Newest first reads three cases a sitting, and eighty newer ones keep coming.
    for order in [Order::Newest, Order::Severity] {
        assert_eq!(wait(incident, order).hours, None);
        assert_eq!(wait(incident, order).read, 0);
    }
}

#[test]
fn read_in_a_few_of_the_replays_is_not_never() {
    let mut inputs = with_incidents(24 * 5, 1, "low");
    // Two and a half quiet hours after the incident. Newest first reads it if somebody sits
    // down just then, which they do in some of the replays.
    let opened = at(54.5);
    inputs.cases.retain(|c| {
        let after = c.opened_at - opened;
        after <= chrono::Duration::zero() || after > chrono::Duration::minutes(150)
    });
    let r = replay(&inputs, 9);
    let w = wait(&r.incidents[0], Order::Newest);
    assert!((1..=STARTS / 2).contains(&w.read), "{w:?}");
    assert_eq!((w.hours, w.in_a_day), (None, w.read));
    let found = w.in_a_day as f64 / STARTS as f64;
    assert_eq!(r.orders[0].incidents_in_a_day, found);
}

#[test]
fn severity_finds_what_is_marked_severe() {
    let r = replay(&with_incidents(24 * 5, 1, "high"), 9);
    assert_eq!(wait(&r.incidents[0], Order::Severity).in_a_day, STARTS);
    assert_eq!(r.orders[1].order, Order::Severity);
    assert_eq!(r.orders[1].severe_in_a_day, Some(1.0));
    assert_eq!(r.orders[0].severe_in_a_day, Some(0.0));
}

#[test]
fn the_person_reads_exactly_the_daily_number() {
    let inputs = noise(24 * 6);
    let queue = Queue::new(&inputs);
    let span = queue.span(&policy(50)).unwrap();
    for start in 0..STARTS {
        for read_at in queue.read(50, span, start) {
            // The first sittings are of different length, so count from the second day.
            let day = |i: &&i64| (span.0 + DAY..span.0 + 2 * DAY).contains(*i);
            assert_eq!(read_at.iter().filter(day).count(), 50);
        }
    }
}

#[test]
fn half_is_half_also_when_few_cases_are_read() {
    let mut inputs = noise(24 * 7);
    for c in inputs.cases.iter_mut().step_by(2) {
        c.trigger.level = "critical".into();
    }
    let queue = Queue::new(&inputs);
    for per_day in [1, 2, 3, 4, 9, 10, 50] {
        let span = queue.span(&policy(per_day)).unwrap();
        let read_at = &queue.read(per_day, span, 0)[3];
        // Two whole days from the first sitting.
        let first = read_at.iter().min().unwrap();
        let read = (0..read_at.len()).filter(|&i| read_at[i] < first + 2 * DAY);
        let (severe, rest): (Vec<usize>, Vec<usize>) = read.partition(|&i| queue.items[i].severe());
        assert_eq!(severe.len() + rest.len(), 2 * per_day);
        // A random pick can tip it, by two at the most before the slots after it even it out.
        // At the end of a sitting of thirty there are none.
        let tipped = match 2 * per_day {
            0..10 => 0,
            read => 2 * (read / SITTING + 1),
        };
        assert!(
            severe.len().abs_diff(rest.len()) <= tipped,
            "{per_day} a day: {} severe and {} others",
            severe.len(),
            rest.len()
        );
    }
}

#[test]
fn the_counts_do_not_know_the_future() {
    let inputs = RankInputs {
        cases: vec![
            case("plain", 0),
            closed(case("closed", 1), 40.0),
            case("judged", 2),
            case("later", 50),
        ],
        decisions: vec![decision("judged", Disposition::Malicious, 30.0)],
        ..Default::default()
    };
    let queue = Queue::new(&inputs);
    let count = |hours: f64, closed_only: bool| {
        queue
            .counts(at(hours).timestamp_micros(), closed_only)
            .len()
    };
    assert_eq!(count(23.9, false), 0, "a case counts when it is a day old");
    assert_eq!(count(25.5, false), 2);
    assert_eq!(count(29.0, false), 3);
    assert_eq!(count(31.0, false), 2, "judged malicious: no longer normal");
    assert_eq!(count(73.9, false), 2);
    assert_eq!(count(74.1, false), 3, "the last case is a day old");
    assert_eq!(count(39.0, true), 0, "nothing is closed yet");
    assert_eq!(count(41.0, true), 1);
    assert_eq!(
        count(15.0 * 24.0 + 1.5, false),
        1,
        "two weeks back, no more"
    );
}

#[test]
fn a_judgement_counts_from_when_it_was_made() {
    let (bad, good) = (Disposition::Malicious, Disposition::Benign);
    let person = OutcomeSource::HumanReview;
    let is_normal = |decisions: &[(Disposition, f64)], outcome_at: Option<(Disposition, f64)>| {
        let inputs = RankInputs {
            cases: vec![case("a", 0)],
            decisions: decisions
                .iter()
                .map(|(d, hours)| decision("a", *d, *hours))
                .collect(),
            outcomes: outcome_at
                .iter()
                .map(|(d, hours)| outcome("a", *d, person, *hours))
                .collect(),
            ..Default::default()
        };
        let queue = Queue::new(&inputs);
        let count = |hours: f64| queue.counts(at(hours).timestamp_micros(), false).len();
        [29.0, 31.0, 51.0].map(|hours| count(hours) == 1)
    };
    // Found on hour 30. That somebody confirms it much later changes nothing before that.
    assert_eq!(is_normal(&[(bad, 30.0)], None), [true, false, false]);
    assert_eq!(
        is_normal(&[(bad, 30.0)], Some((bad, 900.0))),
        [true, false, false]
    );
    assert_eq!(
        is_normal(&[(bad, 30.0), (bad, 900.0)], None),
        [true, false, false]
    );
    // Changed on hour 50, one way and the other.
    assert_eq!(
        is_normal(&[(bad, 30.0), (good, 50.0)], None),
        [true, false, true]
    );
    assert_eq!(
        is_normal(&[(good, 30.0), (bad, 50.0)], None),
        [true, true, false]
    );
    // An outcome outranks a decision, but not before it is there.
    assert_eq!(
        is_normal(&[(bad, 30.0)], Some((good, 50.0))),
        [true, false, true]
    );
}

#[test]
fn only_people_say_what_an_incident_is() {
    let mut by_agent = case("agent", 0);
    by_agent.verdict = Some(AgentVerdict {
        disposition: Disposition::Malicious,
        severity: 9,
        confidence: 0.99,
        rationale: String::new(),
        proposed_action: None,
    });
    let mut changed = decision("changed", Disposition::Benign, 2.0);
    changed.supersedes = Some("d-changed-1".into());
    let inputs = RankInputs {
        cases: ["automated", "changed", "person", "review", "overruled"]
            .map(|id| case(id, 0))
            .into_iter()
            .chain([by_agent])
            .collect(),
        decisions: vec![
            decision("changed", Disposition::Malicious, 1.0),
            changed,
            decision("person", Disposition::Suspicious, 1.0),
            decision("overruled", Disposition::Malicious, 1.0),
        ],
        outcomes: vec![
            outcome(
                "automated",
                Disposition::Malicious,
                OutcomeSource::Automated,
                0.0,
            ),
            outcome(
                "review",
                Disposition::Malicious,
                OutcomeSource::HumanReview,
                0.0,
            ),
            outcome(
                "overruled",
                Disposition::Benign,
                OutcomeSource::ExternalIr,
                0.0,
            ),
        ],
        ..Default::default()
    };
    let queue = Queue::new(&inputs);
    let adverse: Vec<&str> = queue
        .items
        .iter()
        .filter(|i| i.adverse.is_some())
        .map(|i| i.case.id.as_str())
        .collect();
    assert_eq!(adverse, ["person", "review"]);
    // To the counts, as in the console, a case that the agent or a feed found bad is not normal.
    let normal = queue.counts(at(30.0).timestamp_micros(), false).len();
    assert_eq!(normal, 2, "changed and overruled");
}

#[test]
fn what_the_agent_closed_is_history_but_not_queue() {
    let mut by_hand = closed(case("by-hand", 0), 3.0);
    by_hand.record("analyst:ann", "closed", at(3.0));
    let mut assigned = case("assigned", 0);
    assigned.assignee = Some("ann".into());
    let mut escalated = case("escalated", 0);
    escalated.record("sla", "overdue", at(5.0));
    let inputs = RankInputs {
        cases: vec![
            closed(case("by-agent", 0), 1.0),
            by_hand,
            assigned,
            escalated,
        ],
        ..Default::default()
    };
    let queue = Queue::new(&inputs);
    let volume = queue.report(&policy(50)).unwrap().volume;
    assert_eq!((volume.opened, volume.waited, volume.handled), (4, 3, 2));
    assert_eq!(volume.days, 1);
    assert_eq!(queue.counts(at(30.0).timestamp_micros(), false).len(), 4);
}

#[test]
fn one_attack_is_one_incident() {
    let on = |id: &str, hours: i64, host: &str, ip: Option<&str>| {
        let mut c = case(id, hours);
        c.trigger.event.host = host.into();
        if let Some(ip) = ip {
            let fields = &mut c.trigger.event.fields;
            fields.insert("src_ip".into(), ip.into());
        }
        c
    };
    let mut linked = on("linked", 500, "h9", None);
    linked.linked_cases = vec!["a".into(), "not judged".into()];
    let mut ahead = on("i", 300, "h5", None);
    ahead.linked_cases = vec!["k".into()]; // a link to a later case
    let inputs = RankInputs {
        cases: vec![
            on("a", 0, "h1", None),
            on("b", 20, "h1", Some("203.0.113.7")), // same host as a
            on("c", 40, "h2", Some("203.0.113.7")), // same address as b
            on("d", 60, "h3", Some("h2")),          // from the machine of c
            on("e", 61, "h4", None),                // an hour after d
            on("f", 90, "h3", None),                // same host as d, but more than a day later
            on("g", 200, "-", None),                // no host is not a host in common
            on("h", 202, "-", None),
            ahead,
            on("j", 350, "h6", None),
            on("k", 400, "h7", None),
            linked,
        ],
        ..Default::default()
    };
    let inputs = RankInputs {
        decisions: inputs
            .cases
            .iter()
            .map(|c| decision(&c.id, Disposition::Malicious, 600.0))
            .collect(),
        ..inputs
    };
    let queue = Queue::new(&inputs);
    let incidents: Vec<Vec<&str>> = queue
        .incidents()
        .iter()
        .map(|cases| {
            cases
                .iter()
                .map(|&i| queue.items[i].case.id.as_str())
                .collect()
        })
        .collect();
    let attack = vec!["a", "b", "c", "d", "e", "linked"];
    let others = ["f", "g", "h"].map(|id| vec![id]);
    let expected = [
        vec![attack],
        others.to_vec(),
        vec![vec!["i", "k"], vec!["j"]],
    ]
    .concat();
    assert_eq!(incidents, expected, "by the first case of each");
}

#[test]
fn an_incident_is_as_bad_as_its_worst_case() {
    let mut inputs = noise(24 * 6);
    for (id, hours, found) in [
        ("a", 60.0, Disposition::Malicious),
        ("b", 60.5, Disposition::Suspicious),
        ("c", 90.0, Disposition::Suspicious),
    ] {
        inputs.cases.push(opened(id, hours));
        inputs.decisions.push(decision(id, found, 500.0));
    }
    let r = replay(&inputs, 9);
    let judged: Vec<_> = r.incidents.iter().map(|i| (i.cases, i.judged)).collect();
    let expected = [(2, Disposition::Malicious), (1, Disposition::Suspicious)];
    assert_eq!(judged, expected);
}

/// Incidents found within a day, on average.
fn found(r: &Replay, order: Order) -> f64 {
    r.orders[order as usize].incidents_in_a_day
}

#[test]
fn a_verdict_needs_six_incidents_and_a_clear_lead() {
    let others = [Order::Newest, Order::Severity];
    let r = |incidents: usize| replay(&with_incidents(24 * 13, incidents, "low"), 27);
    let five = r(5);
    assert_eq!(five.incidents.len(), 5);
    let few = others.map(|o| (o, Verdict::TooFewIncidents));
    assert_eq!(verdicts(&five), few);
    // Newest first finds most of them in one replay of nine, by luck. Six are not enough then.
    let six = r(6);
    assert_eq!(verdicts(&six), others.map(|o| (o, Verdict::Unclear)));
    let (lucky, c) = (found(&six, Order::Newest), &six.result[0]);
    assert!(lucky > 0.4 && (c.gained - (6.0 - lucky)).abs() < 1e-9);
    assert_eq!(c.lost, 0.0);
    assert_eq!(verdicts(&r(8)), others.map(|o| (o, Verdict::Better)));
    // One that cannot be followed for a day does not make up the number.
    let mut inputs = with_incidents(24 * 13, 5, "low");
    inputs
        .cases
        .push(with(opened("early", 30.0), "early", "low"));
    let judged = decision("early", Disposition::Malicious, 10_000.0);
    inputs.decisions.push(judged);
    let r = replay(&inputs, 27);
    assert_eq!((r.incidents.len(), r.incidents_outside), (5, 1));
    assert_eq!(verdicts(&r), few);
}

#[test]
fn many_lucky_hours_are_not_a_lead() {
    // Of 20 cases an hour half are new every time and half are logins. Three attacks are severe,
    // and ten look like a login. The suggested order finds those three in every replay. Newest
    // first finds each of the thirteen in one or two of nine.
    let mut inputs = RankInputs::default();
    for n in 0..20 * 24 * 17 {
        let rule = if n % 2 == 0 {
            format!("odd-{n}")
        } else {
            "login".into()
        };
        let c = opened(&format!("c{n}"), f64::from(n) / 20.0);
        inputs.cases.push(with(c, &rule, "low"));
    }
    for n in 0..13 {
        let id = format!("attack-{n}");
        let c = opened(&id, 54.52 + 25.0 * f64::from(n));
        let (rule, level) = if n % 4 == 1 {
            (id.as_str(), "high")
        } else {
            ("login", "low")
        };
        inputs.cases.push(with(c, rule, level));
        let judged = decision(&id, Disposition::Malicious, 10_000.0);
        inputs.decisions.push(judged);
    }
    let r = replay(&inputs, 54);
    assert_eq!(found(&r, Order::Suggested), 3.0);
    assert!((1.0..2.0).contains(&found(&r, Order::Newest)));
    let c = &r.result[0];
    assert!(c.lost > 0.9 && c.gained > 2.5, "{c:?}");
    assert_eq!(c.verdict, Verdict::Unclear);
}

#[test]
fn an_order_that_loses_what_newest_first_finds_is_called_worse() {
    let mut inputs = RankInputs::default();
    for day in 0..10 {
        let mut add = |id: String, hours: f64, rule: &str, level: &str| {
            let c = opened(&id, f64::from(day) * 24.0 + hours);
            inputs.cases.push(with(c, rule, level));
        };
        // Every night brings more severe cases and more rare ones than anybody reads. At noon
        // there is an attack that looks like the most common case of all.
        for n in 0..60 {
            let hours = f64::from(n) / 15.0;
            add(format!("severe-{day}-{n}"), hours, "severe", "high");
            add(
                format!("rare-{day}-{n}"),
                hours,
                &format!("rare-{day}-{n}"),
                "low",
            );
            add(format!("login-{day}-{n}"), hours, "login", "low");
        }
        if (2..8).contains(&day) {
            add(format!("attack-{day}"), 12.0, "login", "low");
        }
    }
    for day in 2..8 {
        let found = decision(&format!("attack-{day}"), Disposition::Malicious, 900.0);
        inputs.decisions.push(found);
    }
    let r = replay(&inputs, 9);
    assert_eq!(found(&r, Order::Newest), 6.0);
    assert_eq!(found(&r, Order::Severity), 0.0);
    assert_eq!(found(&r, Order::Suggested), 0.0);
    // Nothing found is no better than nothing found.
    let expected = [
        (Order::Newest, Verdict::Worse),
        (Order::Severity, Verdict::Unclear),
    ];
    assert_eq!(verdicts(&r), expected);
    assert_eq!((r.result[0].gained, r.result[0].lost), (0.0, 6.0));
}

#[test]
fn a_small_difference_can_be_chance() {
    // Against the exact test: both ways, 6 to 0 has a chance of 3 %, 5 to 0 of 6 %, 8 to 1 of
    // 4 % and 7 to 1 of 7 %.
    let clear = [(6.0, 0.0), (8.0, 1.0), (14.0, 4.0), (600.0, 530.0)];
    let chance = [(5.0, 0.0), (7.0, 1.0), (12.0, 4.0), (600.0, 540.0)];
    for (gained, lost) in clear {
        assert_eq!(verdict(700, gained, lost), Verdict::Better);
        assert_eq!(verdict(700, lost, gained), Verdict::Worse);
    }
    for (gained, lost) in chance.into_iter().chain([(0.0, 0.0), (3.0, 3.0)]) {
        assert_eq!(verdict(700, gained, lost), Verdict::Unclear);
        assert_eq!(verdict(700, lost, gained), Verdict::Unclear);
    }
    assert_eq!(verdict(6, 6.0, 0.0), Verdict::Better);
    assert_eq!(verdict(5, 6.0, 0.0), Verdict::TooFewIncidents);
}

#[test]
fn incidents_in_the_warm_up_or_on_the_last_day_are_left_out_and_counted() {
    let mut inputs = with_incidents(24 * 5, 1, "low");
    for (id, hours) in [("early", 30.0), ("late", 119.0)] {
        inputs.cases.push(with(opened(id, hours), id, "low"));
        inputs
            .decisions
            .push(decision(id, Disposition::Malicious, 200.0));
    }
    let r = replay(&inputs, 9);
    assert_eq!((r.incidents.len(), r.incidents_outside), (1, 2));
}

#[test]
fn days_limits_the_report_but_not_the_history() {
    let inputs = noise(24 * 20);
    let queue = Queue::new(&inputs);
    let report = |days| {
        let days = Some(days);
        queue.report(&RankPolicy { per_day: 9, days }).unwrap()
    };
    let three = report(3);
    let replay = three.replay.unwrap();
    assert_eq!((replay.to - replay.from).num_days(), 3);
    assert_eq!(replay.new_texts, 0.0);
    // How much there is to read is about the same three days.
    let volume = three.volume;
    assert_eq!((volume.first, volume.last), (replay.from, replay.to));
    assert_eq!((volume.opened, volume.waited, volume.days), (721, 721, 3));
    // More days than there are still leaves the first two for the history.
    let all = report(u32::MAX);
    assert_eq!((all.volume.opened, all.volume.days), (24 * 20 * 10, 20));
    let from = all.replay.unwrap().from;
    assert_eq!((from - all.volume.first).num_hours(), 48);
}

#[test]
fn a_clock_that_is_ahead_changes_nothing() {
    let mut clean = with_incidents(24 * 30, 20, "low");
    clean.read_at = Some(at(24.0 * 30.0));
    let mut inputs = clean.clone();
    for (n, hours) in [24 * 31 + 1, 9_000, 90_000].into_iter().enumerate() {
        inputs.cases.push(case(&format!("ahead-{n}"), hours));
    }
    for days in [None, Some(7)] {
        let policy = RankPolicy { per_day: 9, days };
        let report = |inputs: &RankInputs| Queue::new(inputs).report(&policy).unwrap();
        let (expected, mut report) = (report(&clean), report(&inputs));
        assert_eq!((expected.volume.misdated, report.volume.misdated), (0, 3));
        report.volume.misdated = 0;
        let json = |r: &RankReport| serde_json::to_string(r).unwrap();
        assert_eq!(json(&report), json(&expected));
    }
    // A wrong time zone is not a wrong clock, and without the time of reading all are believed.
    clean.cases.push(case("zone", 24 * 31 - 1));
    assert_eq!(Queue::new(&clean).misdated, 0);
    inputs.read_at = None;
    assert_eq!(Queue::new(&inputs).misdated, 0);
}

#[test]
fn an_old_clock_hides_no_incident() {
    let clean = with_incidents(24 * 30, 20, "low");
    let found = |r: &Replay| {
        let in_a_day = |i: &Incident| i.waits.iter().map(|w| w.in_a_day).collect::<Vec<_>>();
        let found: Vec<_> = r
            .incidents
            .iter()
            .map(|i| (i.first_case.clone(), in_a_day(i)))
            .collect();
        (found, verdicts(r))
    };
    // One from 1981, and one from 1601, where Windows begins to count.
    for hours in [-400_000, -3_731_808] {
        let mut inputs = clean.clone();
        inputs.cases.push(case("old", hours));
        let report = Queue::new(&inputs).report(&policy(9)).unwrap();
        assert_eq!(report.volume.opened, inputs.cases.len());
        assert_eq!(found(&report.replay.unwrap()), found(&replay(&clean, 9)));
    }
}

#[test]
fn a_few_cases_from_a_wrong_clock_are_pointed_out() {
    let mut inputs = noise(24 * 30);
    let first = inputs.cases.iter().map(|c| c.opened_at).min().unwrap();
    let early = |inputs: &RankInputs| {
        let volume = Queue::new(inputs).report(&policy(9)).unwrap().volume;
        volume.early.map(|e| (e.cases, e.until))
    };
    assert_eq!(early(&inputs), None);
    // Four days of 1981, and one of 2001.
    for hours in [-400_000, -399_976, -399_952, -399_928, -220_000] {
        let old = case(&format!("old{hours}"), hours);
        inputs.cases.push(old);
    }
    assert_eq!(early(&inputs), Some((5, first)));
}

#[test]
fn what_came_after_an_outage_is_part_of_the_report() {
    // A long time, then three weeks of silence, and then four days with an attack.
    let mut inputs = noise(24 * 25);
    let back = 24 * 46;
    for n in 0..24 * 4 {
        inputs.cases.push(case(&format!("after-{n}"), back + n));
    }
    let c = opened("attack", back as f64 + 30.5);
    inputs.cases.push(with(c, "attack", "high"));
    let judged = decision("attack", Disposition::Malicious, 10_000.0);
    inputs.decisions.push(judged);
    inputs.read_at = Some(at((back + 24 * 4) as f64));
    let report = Queue::new(&inputs).report(&policy(9)).unwrap();
    assert_eq!(report.volume.opened, inputs.cases.len());
    assert_eq!(
        (report.volume.misdated, report.volume.days),
        (0, 25 + 4 + 1)
    );
    assert!(report.volume.early.is_none(), "many old cases are real");
    let r = report.replay.unwrap();
    assert_eq!((r.incidents.len(), found(&r, Order::Suggested)), (1, 1.0));
}

#[test]
fn the_report_says_how_old_the_oldest_closed_case_is() {
    let mut inputs = noise(24 * 20);
    assert_eq!(replay(&inputs, 9).oldest_closed, None);
    // `garmr cases prune` goes by the last change. Somebody closed an old case at hour 480, and
    // the one that has been left alone the longest was changed at hour 400.
    for (n, changed) in [(10, 480.0), (3_000, 400.0), (2_000, 450.0)] {
        inputs.cases[n].state = CaseState::Closed;
        inputs.cases[n].updated_at = at(changed);
    }
    assert_eq!(replay(&inputs, 9).oldest_closed, Some(at(400.0)));
}

#[test]
fn all_orders_read_equally_many_cases() {
    let mut inputs = with_incidents(24 * 6, 3, "critical");
    for (n, c) in inputs.cases.iter_mut().enumerate() {
        if n % 7 == 0 {
            *c = closed(c.clone(), n as f64 / 10.0 + 1.0);
        }
    }
    let queue = Queue::new(&inputs);
    let span = queue.span(&policy(70)).unwrap();
    assert!((0..).zip(Order::ALL).all(|(n, order)| order as usize == n));
    for start in 0..STARTS {
        let read = queue.read(70, span, start);
        let many = |r: &Vec<i64>| r.iter().filter(|&&at| at != NEVER).count();
        assert!(many(&read[0]) > 200);
        assert!(read.iter().all(|r| many(r) == many(&read[0])));
    }
}

#[test]
fn the_report_does_not_depend_on_the_order_of_the_input() {
    let mut inputs = random_inputs(5, 150, 9);
    // Some case has to have more than one of each.
    let outcome = inputs.outcomes[0].clone();
    for (n, said) in [Disposition::Malicious, Disposition::Benign]
        .into_iter()
        .enumerate()
    {
        let mut o = outcome.clone();
        o.outcome_id = format!("more-{n}");
        o.disposition = said;
        o.created_at += chrono::Duration::hours(20 * (n as i64 + 1));
        inputs.outcomes.push(o);
    }
    let mut turned = inputs.clone();
    turned.cases.reverse();
    turned.decisions.reverse();
    turned.outcomes.reverse();
    let (one, other) = (Queue::new(&inputs), Queue::new(&turned));
    let json = |q: &Queue| serde_json::to_string(&q.report(&policy(7))).unwrap();
    assert_eq!(json(&one), json(&other));
    let judged = |q: &Queue| q.items.iter().map(|i| i.judged.clone()).collect::<Vec<_>>();
    assert_eq!(judged(&one), judged(&other));
    assert!(judged(&one).iter().any(|j| j.len() > 2));
    assert!(judged(&one).iter().all(|j| j.is_sorted()));
}

#[test]
fn too_little_history_gives_no_replay() {
    assert!(Queue::new(&RankInputs::default())
        .report(&policy(50))
        .is_none());
    let inputs = noise(48);
    let report = Queue::new(&inputs).report(&policy(50)).unwrap();
    assert_eq!(report.volume.opened, 480);
    assert!(report.replay.is_none());
    assert!(Queue::new(&inputs).draw(&policy(50), 25).is_empty());
}

#[test]
fn the_sample_holds_what_each_order_showed() {
    let mut inputs = noise(24 * 7);
    for (n, c) in inputs.cases.iter_mut().enumerate() {
        c.trigger.level = ["low", "high", "medium"][n % 3].into();
        c.trigger.rule_id = format!("rule-{}", n % 7);
    }
    let queue = Queue::new(&inputs);
    let span = queue.span(&policy(30)).unwrap();
    let runs = queue.runs(30, span);
    let drawn = queue.draw(&policy(30), 25);
    for (o, order) in Order::ALL.iter().enumerate() {
        let cases: Vec<&str> = drawn
            .iter()
            .filter(|d| d.orders.contains(order))
            .map(|d| d.case.id.as_str())
            .collect();
        let expected = if Order::SAMPLED.contains(order) {
            25
        } else {
            0
        };
        assert_eq!(cases.len(), expected, "{order:?}");
        for (i, item) in queue.items.iter().enumerate() {
            if cases.contains(&item.case.id.as_str()) {
                assert!(runs.iter().any(|run| run[o][i] != NEVER));
            }
        }
    }
    let ids = |d: &[Drawn]| d.iter().map(|d| d.case.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&drawn), ids(&queue.draw(&policy(30), 25)));
    // Asked for more than there are, it gives every case that the order showed, once.
    let all = queue.draw(&policy(30), 100_000);
    for &order in &Order::SAMPLED {
        let o = Order::ALL.iter().position(|x| *x == order).unwrap();
        let shown = |i: &usize| runs.iter().any(|run| run[o][*i] != NEVER);
        let times = all.iter().flat_map(|d| &d.orders).filter(|x| **x == order);
        assert_eq!(
            times.count(),
            (0..queue.items.len()).filter(shown).count(),
            "{order:?}"
        );
    }
    // Shuffled: not grouped by order.
    let orders: Vec<_> = drawn.iter().map(|d| d.orders[0]).collect();
    assert!(!orders.is_sorted());
}

#[test]
fn the_opening_time_does_not_show_what_a_case_was_drawn_for() {
    // A hundred cases an hour. Newest first reads those of the last ten minutes or so.
    let cases = (0..24 * 5 * 100)
        .map(|n| opened(&format!("c{n}"), f64::from(n) / 100.0))
        .collect();
    let inputs = RankInputs {
        cases,
        ..Default::default()
    };
    let drawn = Queue::new(&inputs).draw(&policy(50), 120);
    let newest = drawn.iter().filter(|d| d.orders.contains(&Order::Newest));
    let (mut hours, mut quarters) = ([0; 8], [0; 4]);
    for d in newest {
        let minute = (d.case.opened_at.timestamp() - T0) / 60;
        hours[(minute / 60 % 8) as usize] += 1;
        quarters[(minute % 60 / 15) as usize] += 1;
    }
    assert!(hours.iter().all(|&n| n >= 120 / 8 / 4), "{hours:?}");
    assert!(quarters.iter().all(|&n| n >= 120 / 4 / 2), "{quarters:?}");
}

/// A reader of one case per sitting, and five cases at once: an odd one that a person
/// judged, and then four severe ones of a rule that has been seen before.
fn five_at_once(last: f64) -> RankInputs {
    let mut cases = vec![
        closed(with(opened("first", 0.0), "common", "high"), 1.0),
        with(opened("odd", 54.5), "odd", "low"),
        // Too late to be followed for a day, so it does not count among the severe ones.
        with(opened("late", last - 1.0), "common", "high"),
        closed(with(opened("last", last), "last", "low"), last),
    ];
    for n in 1..=4 {
        let c = opened(&format!("common-{n}"), 54.5 + f64::from(n) / 20.0);
        cases.push(with(c, "common", "high"));
    }
    // Enough behind the counts to go by them. The agent closed these, so nobody reads them.
    for n in 0..20 {
        let c = opened(&format!("plain-{n}"), 0.0);
        cases.push(closed(with(c, "plain", "low"), 1.0));
    }
    RankInputs {
        cases,
        decisions: vec![decision("odd", Disposition::Malicious, 500.0)],
        ..Default::default()
    }
}

#[test]
fn the_numbers_can_be_worked_out_by_hand() {
    // The replay starts at hour 48, and the nine first sittings are 8, 7 1/9, 6 2/9 ... 8/9
    // hours after that. The odd case opens at 6.5, so somebody sits down 11/18 to 7 13/18 hours
    // later, at every 8/9 of an hour. The fifth of those nine waits is 4 1/6 hours. Newest first
    // and severity take the four others before it, which is 32 hours more. The suggested order
    // begins with a severe case, and the odd one is next, eight hours later.
    let r = replay(&five_at_once(200.0), 3);
    let waits = r.incidents[0].waits.iter().map(|w| w.hours.unwrap());
    let (rarest, suggested) = (4.0 + 1.0 / 6.0, 12.0 + 1.0 / 6.0);
    let expected = [rarest + 32.0, rarest + 32.0, rarest, suggested, suggested];
    for (wait, expected) in waits.zip(expected) {
        assert!((wait - expected).abs() < 1e-6, "{wait} {expected}");
    }
    let found: Vec<_> = r.orders.iter().map(|o| o.incidents_in_a_day).collect();
    assert_eq!(found, [0.0, 0.0, 1.0, 1.0, 1.0]);
    // Three sittings are within a day of the severe cases, so three of the four make it, and
    // two if the odd one takes a place.
    let severe: Vec<_> = r.orders.iter().map(|o| o.severe_in_a_day).collect();
    assert_eq!(severe, [0.75, 0.75, 0.5, 0.5, 0.5].map(Some));
    assert!(r.orders.iter().all(|o| o.kinds_seen == 1.0));
    assert!(r.orders.iter().all(|o| o.adverse_read == Some(1.0)));

    // The same, but it all ends before anybody gets to the fifth case.
    let r = replay(&five_at_once(78.9), 3);
    let kinds: Vec<_> = r.orders.iter().map(|o| o.kinds_seen).collect();
    assert_eq!(kinds, [0.5, 0.5, 1.0, 1.0, 1.0]);
    let read: Vec<_> = r.orders.iter().map(|o| o.adverse_read).collect();
    assert_eq!(read, [0.0, 0.0, 1.0, 1.0, 1.0].map(Some));
    assert_eq!(wait(&r.incidents[0], Order::Newest).read, 0);
}

#[test]
fn a_text_that_has_been_gone_for_two_weeks_is_new_again() {
    let inputs = RankInputs {
        cases: vec![case("a", 0), case("b", 60), case("c", 460)],
        ..Default::default()
    };
    assert_eq!(replay(&inputs, 50).new_texts, 0.5);
}

/// Made-up cases with everything the replay looks at, spread unevenly over some days.
fn random_inputs(seed: u64, cases: usize, days: u64) -> RankInputs {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 8) % below
    };
    let mut inputs = RankInputs::default();
    let mut minutes: Vec<u64> = (0..cases).map(|_| random(days * 24 * 60)).collect();
    minutes.sort_unstable();
    minutes.dedup();
    for (n, minute) in minutes.into_iter().enumerate() {
        let (id, hours) = (format!("c{n}"), minute as f64 / 60.0);
        let level = ["low", "medium", "high", "critical"][random(4) as usize];
        let rule = random(4).min(random(4));
        let mut c = with(opened(&id, hours), &format!("rule-{rule}"), level);
        c.trigger.event.message = ["started", "stopped", "failed"][random(3) as usize].into();
        let later = hours + random(60) as f64;
        if random(2) == 0 {
            c = closed(c, later);
            if random(2) == 0 {
                c.assignee = Some("ann".into());
            }
        }
        if random(6) == 0 {
            c.verdict = Some(AgentVerdict {
                disposition: Disposition::Malicious,
                severity: 9,
                confidence: 0.9,
                rationale: String::new(),
                proposed_action: None,
            });
        }
        let mut said_at = later;
        while random(4) == 0 {
            let found = [
                Disposition::Malicious,
                Disposition::Suspicious,
                Disposition::Benign,
            ];
            let found = found[random(3) as usize];
            said_at += 1.0 + random(90) as f64;
            if random(3) == 0 {
                let source = match random(3) {
                    0 => OutcomeSource::Automated,
                    _ => OutcomeSource::HumanReview,
                };
                inputs.outcomes.push(outcome(&id, found, source, said_at));
            } else {
                inputs.decisions.push(decision(&id, found, said_at));
            }
        }
        inputs.cases.push(c);
    }
    inputs
}

/// The replay once more, as plainly as it can be said: at every sitting, look at every case.
/// The suggested order comes from the console, given the store as it would have been by then.
fn read_plainly(inputs: &RankInputs, order: Order, per_day: usize, start: i64) -> Vec<i64> {
    let micros = |t: DateTime<Utc>| t.timestamp_micros();
    let cases = &inputs.cases;
    let level = |c: &Case| {
        let levels = ["critical", "high", "medium", "low"];
        levels.iter().position(|l| *l == c.trigger.level).unwrap()
    };
    // A person has had to do with it, now or later. The agent closes the others by itself.
    let waits = |c: &Case| {
        let of_case = |o: &&IncidentOutcome| o.case_id.as_ref() == Some(&c.id);
        let mut outcomes = inputs.outcomes.iter().filter(of_case);
        c.state != CaseState::Closed
            || c.assignee.is_some()
            || inputs.decisions.iter().any(|d| d.case_id == c.id)
            || outcomes.any(|o| o.source != OutcomeSource::Automated)
    };
    let what = |c: &Case| (c.trigger.rule_id.clone(), c.trigger.event.message.clone());
    let first = micros(cases[0].opened_at) + 48 * HOUR;
    let last = micros(cases.last().unwrap().opened_at);
    let mut read_at = vec![NEVER; cases.len()];
    let mut read: Vec<usize> = Vec::new();
    let mut kinds = Kinds::default();
    let mut at = first + (9 - start) * 8 * HOUR / 9;
    for slots in [per_day.div_ceil(3), (per_day + 1) / 3, per_day / 3]
        .iter()
        .cycle()
    {
        let now = DateTime::from_timestamp_micros(at).unwrap();
        let mut outcomes = inputs.outcomes.clone();
        outcomes.retain(|o| o.created_at <= now);
        let mut decisions = inputs.decisions.clone();
        decisions.retain(|d| d.created_at <= now);
        let adverse = adverse_cases(cases, &outcomes, &decisions);
        let known: Vec<&Case> = cases
            .iter()
            .filter(|c| c.opened_at <= now)
            .filter(|c| {
                let closed = c.state == CaseState::Closed && c.state_changed_at.unwrap() <= now;
                closed || order != Order::SuggestedClosedOnly
            })
            .collect();
        let queue = (0..cases.len())
            .filter(|&i| (first..=at).contains(&micros(cases[i].opened_at)) && waits(&cases[i]));
        let mut next: Vec<usize> = if matches!(order, Order::Suggested | Order::SuggestedClosedOnly)
        {
            let history = History::of(known, &mut kinds, &adverse, now);
            let queue: Vec<Case> = queue
                .map(|i| {
                    let mut c = cases[i].clone();
                    // Whatever became of it then, here it waits until the reader closes it. That the
                    // agent escalated it is not replayed.
                    c.state = CaseState::New;
                    c.verdict = None;
                    if let Some(n) = read.iter().position(|r| *r == i) {
                        // One after the other, up to the moment of the sitting.
                        let at = read_at[i] - (cases.len() - n) as i64;
                        let at = DateTime::from_timestamp_micros(at).unwrap();
                        c.state = CaseState::Closed;
                        c.record("analyst:ann", "closed", at);
                        c.transcript.last_mut().unwrap().entry_id = "closed:".into();
                    }
                    c
                })
                .collect();
            suggest(&queue, &mut kinds, &history, &[], now)
                .iter()
                .map(|p| cases.iter().position(|c| c.id == p.case_id).unwrap())
                .collect()
        } else {
            let normal = |c: &&&Case| {
                let days = (at - 15 * DAY..=at - DAY).contains(&micros(c.opened_at));
                days && !adverse.contains(&c.id)
            };
            let history: Vec<&&Case> = known.iter().filter(normal).collect();
            let rarity = |c: &Case| {
                let rule = history
                    .iter()
                    .filter(|h| h.trigger.rule_id == c.trigger.rule_id);
                let both = history.iter().filter(|h| what(h) == what(c));
                (rule.count() as f64 + 0.5) * (both.count() as f64 + 0.5)
            };
            let mut queue: Vec<(usize, f64)> = queue
                .filter(|&i| read_at[i] == NEVER)
                .map(|i| match order {
                    Order::Newest => (i, 0.0),
                    Order::Severity => (i, level(&cases[i]) as f64),
                    _ => (i, rarity(&cases[i])),
                })
                .collect();
            queue.sort_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
            queue.into_iter().map(|(i, _)| i).collect()
        };
        next.truncate(*slots);
        for i in next {
            read_at[i] = at;
            read.push(i);
        }
        if at > last {
            break;
        }
        at += 8 * HOUR;
    }
    read_at
}

#[test]
fn the_replay_agrees_with_a_plain_one() {
    for (seed, cases, days, per_day) in [
        (1, 90, 6, 7),
        (2, 120, 5, 16),
        (3, 60, 20, 5),
        (4, 80, 30, 4),
    ] {
        let inputs = random_inputs(seed, cases, days);
        let queue = Queue::new(&inputs);
        let span = queue.span(&policy(per_day)).unwrap();
        for start in [0, 3, 7] {
            let fast = queue.read(per_day, span, start);
            for (o, &order) in Order::ALL.iter().enumerate() {
                let plain = read_plainly(&inputs, order, per_day, start as i64);
                assert!(plain.iter().any(|&at| at != NEVER));
                assert_eq!(fast[o], plain, "{order:?}, seed {seed}, start {start}");
            }
        }
    }
}

#[test]
fn the_comparison_agrees_with_a_plain_one() {
    for (seed, cases, days, per_day) in [(16, 90, 6, 7), (20, 130, 9, 6)] {
        let inputs = random_inputs(seed, cases, days);
        let queue = Queue::new(&inputs);
        let (from, to) = queue.span(&policy(per_day)).unwrap();
        let opened = |i: usize| inputs.cases[i].opened_at.timestamp_micros();
        let mut incidents = queue.incidents();
        incidents.retain(|cases| opened(cases[0]) >= from && opened(cases[0]) + DAY <= to);
        let r = replay(&inputs, per_day);
        assert_eq!(r.incidents.len(), incidents.len());
        // Any case of an incident will do, and not only the first one.
        let mut by_a_later_case = 0;
        for c in &r.result {
            let (mut gained, mut lost) = (0, 0);
            for start in 0..9 {
                let ours = read_plainly(&inputs, Order::Suggested, per_day, start);
                let theirs = read_plainly(&inputs, c.with, per_day, start);
                for cases in &incidents {
                    // `NEVER` is later than anything.
                    let first = |read: &[i64]| cases.iter().map(|&i| read[i]).min().unwrap();
                    let in_time = opened(cases[0]) + DAY;
                    let first_read = ours[cases[0]];
                    let (ours, theirs) = (first(&ours) <= in_time, first(&theirs) <= in_time);
                    gained += i32::from(ours && !theirs);
                    lost += i32::from(theirs && !ours);
                    by_a_later_case += i32::from(ours && first_read > in_time);
                }
            }
            assert!(gained > 0 && lost > 0, "seed {seed} shows nothing");
            let same = |mean: f64, sum: i32| (mean * 9.0 - f64::from(sum)).abs() < 1e-9;
            assert!(same(c.gained, gained) && same(c.lost, lost), "{c:?}");
            // So it can never point another way than the numbers it is printed beside.
            let lead = found(&r, Order::Suggested) - found(&r, c.with);
            assert!((c.gained - c.lost - lead).abs() < 1e-9);
        }
        assert!(by_a_later_case > 0, "seed {seed} shows nothing");
    }
}
