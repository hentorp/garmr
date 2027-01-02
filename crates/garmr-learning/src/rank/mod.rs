// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What would a person have read, had the queue been sorted in another order?
//!
//! Replays the stored cases for a simulated reader, who sits down three times a day and
//! reads the first cases of the queue. Every [`Order`] gets the same cases and the same
//! reader, so all that differs is what comes first. The main question is how soon each
//! order shows the incidents that people later confirmed.
//!
//! Three rules keep the answer honest:
//!
//! * **Only people say what an incident is.** An analyst decision or an incident outcome
//!   counts. The agent's verdicts do not, and neither do automated outcomes.
//! * **Nothing from the future.** At each sitting the counts know what had been opened,
//!   closed and judged by then, and no more.
//! * **No lucky hour.** With one fixed reading hour, newest first wins or loses by chance,
//!   so the replay runs nine times, with starting times spread over eight hours.
//!
//! The suggested order is the console's own code, [`garmr_analytics::rank`], so the answer is
//! about the order people get to see.
//!
//! Pure: no clock, no I/O, and nothing is written. The background and the measurements
//! are in `docs/architecture/system-one-models.md`.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use garmr_analytics::rank::{
    slots::{ticket, Read, ReadingOrder, Sitting, Waiting},
    History, Kinds, HISTORY_DAYS, LAG_HOURS,
};
use garmr_core::{
    current_decision, current_outcome, frame, is_dangerous, AnalystDecision, Case,
    CaseDecisionView, CaseState, Disposition, IncidentOutcome, OutcomeSource, SeverityBand,
};
use serde::{Deserialize, Serialize};

mod sheet;

pub use sheet::{form, key, one_line, tally, Tally, TallyRow};

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;
/// The counts look this far back, up to [`LAG`] ago.
const HISTORY: i64 = HISTORY_DAYS * DAY;
/// A case counts once it is a day old. Without the lag an attack makes itself look normal
/// while it is going on: on the test data the order then read 47 % of the attacker's cases
/// instead of 61 %.
const LAG: i64 = LAG_HOURS * HOUR;
/// The first two days after the first case only fill the history. Nothing is read.
const WARM_UP: i64 = LAG + DAY;
const SITTINGS_A_DAY: usize = 3;
const BETWEEN_SITTINGS: i64 = DAY / SITTINGS_A_DAY as i64;
/// Replays, with starting times spread evenly between two sittings. Nine in eight hours fall on
/// nine different minutes of the hour. If all sittings fell on the same minute, the opening
/// time of a case in the blind sample could show that newest first had just read it.
const STARTS: usize = 9;
const BETWEEN_STARTS: i64 = BETWEEN_SITTINGS / STARTS as i64;
const NEVER: i64 = i64::MAX;
/// With fewer confirmed incidents than this, two orders cannot be compared. Six out of six is
/// the least that [`clearly`] tells from chance.
pub const MIN_INCIDENTS: usize = 6;

/// How the queue is sorted. Everything per order is kept in this sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    /// Newest first, as the console shows the queue unless somebody picks another order.
    Newest,
    /// Highest severity first, then newest.
    Severity,
    /// Rarest in the installation's own history first, then newest.
    Rarest,
    /// The suggested order in the console: as `Rarest`, but half of the slots go to high and
    /// critical cases, one in ten is random, and no rule fills the top of the queue.
    Suggested,
    /// The suggested order, where a case enters the history only once it is closed. That
    /// makes it harder to repeat an attack until it looks normal, but the history gets thin.
    SuggestedClosedOnly,
}

impl Order {
    pub const ALL: [Order; 5] = [
        Order::Newest,
        Order::Severity,
        Order::Rarest,
        Order::Suggested,
        Order::SuggestedClosedOnly,
    ];

    /// The orders a blind sample is drawn from: the default, the simple fix, and the suggested one.
    pub const SAMPLED: [Order; 3] = [Order::Newest, Order::Severity, Order::Suggested];

    /// The suggested order goes by the name that the console gives it.
    pub fn label(self) -> &'static str {
        match self {
            Order::Newest => "newest first (the default)",
            Order::Severity => "severity, then newest",
            Order::Rarest => "rarest first, no slots for severe",
            Order::Suggested => "suggested (\"most unusual first\")",
            Order::SuggestedClosedOnly => "the same, counting closed cases",
        }
    }

    /// One word, for a column of a table.
    pub fn short(self) -> &'static str {
        match self {
            Order::Newest => "newest",
            Order::Severity => "severity",
            Order::Rarest => "rarest",
            Order::Suggested => "suggested",
            Order::SuggestedClosedOnly => "closed",
        }
    }
}

/// What is read from the store.
#[derive(Debug, Clone, Default)]
pub struct RankInputs {
    pub cases: Vec<Case>,
    pub decisions: Vec<AnalystDecision>,
    pub outcomes: Vec<IncidentOutcome>,
    /// When all this was read. A case that is dated later comes from a wrong clock, and is left
    /// out. `None` believes every clock.
    pub read_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy)]
pub struct RankPolicy {
    /// Cases the person reads a day, spread over three sittings.
    pub per_day: usize,
    /// Report on the last this many days only. What came before still counts as history.
    pub days: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RankReport {
    pub volume: Volume,
    /// `None` when the cases do not reach past the two days that only fill the history.
    pub replay: Option<Replay>,
}

/// How much there is to read in the days of the report, and how much people dealt with.
#[derive(Debug, Clone, Serialize)]
pub struct Volume {
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    /// Days with at least one case, counted back from the last one.
    pub days: usize,
    pub opened: usize,
    /// All but the cases that the agent closed without a person.
    pub waited: usize,
    /// Cases a person judged, closed, commented on or was assigned. That a case was only
    /// read leaves no trace in the store.
    pub handled: usize,
    /// Cases left out of everything else, because they are dated in the future.
    pub misdated: usize,
    /// Set when a few cases are much older than all others, as when a clock was wrong. Each of
    /// their days counts in `days`, which makes the numbers per day too low.
    pub early: Option<Early>,
}

/// The first cases, when they are at most one in fifty and nothing opened for two weeks after.
#[derive(Debug, Clone, Serialize)]
pub struct Early {
    pub cases: usize,
    /// When the next case opened.
    pub until: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Replay {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub per_day: usize,
    pub orders: Vec<OrderResult>,
    /// Incidents that could be followed for a whole day after their first case.
    pub incidents: Vec<Incident>,
    /// Incidents that opened before `from` or in the last 24 hours.
    pub incidents_outside: usize,
    /// The earliest last change of a closed case. Pruning takes the cases that nobody has
    /// touched for some time. Long after `from` therefore means that closed cases have probably
    /// been pruned, and with them the judgements in them.
    pub oldest_closed: Option<DateTime<Utc>>,
    /// Share of the cases whose masked text was new under its rule. When it is high, names
    /// slip through the masking and the counts rest on the rules alone.
    pub new_texts: f64,
    /// The suggested order against newest first, and against severity.
    pub result: Vec<Comparison>,
}

/// What the reader got to see with one order. Means over the replays.
#[derive(Debug, Clone, Serialize)]
pub struct OrderResult {
    pub order: Order,
    /// Incidents where a case was read within a day of the first one.
    pub incidents_in_a_day: f64,
    /// Share of the high and critical cases that were read within a day.
    pub severe_in_a_day: Option<f64>,
    /// Share of the kinds of case (rule and masked text) that were seen at least once.
    /// Orders by rarity do well here by design, so this describes and does not prove.
    pub kinds_seen: f64,
    /// Share of the cases judged malicious or suspicious that were read at all.
    pub adverse_read: Option<f64>,
}

/// Cases that a person judged malicious or suspicious and that belong together.
#[derive(Debug, Clone, Serialize)]
pub struct Incident {
    pub first_case: String,
    pub rule_title: String,
    pub level: String,
    pub opened_at: DateTime<Utc>,
    pub cases: usize,
    pub judged: Disposition,
    /// One per order, in the order of [`Order::ALL`].
    pub waits: Vec<Wait>,
}

/// How long it took until the first case of an incident was read.
#[derive(Debug, Clone, Serialize)]
pub struct Wait {
    pub order: Order,
    /// The median over the replays. `None` means that fewer than half of them read it.
    pub hours: Option<f64>,
    /// In how many replays it was read at all, and within a day.
    pub read: usize,
    pub in_a_day: usize,
}

/// The suggested order against another one.
#[derive(Debug, Clone, Serialize)]
pub struct Comparison {
    pub with: Order,
    pub verdict: Verdict,
    /// Incidents that only the suggested order found within a day. The mean over the replays.
    pub gained: f64,
    /// Incidents that only the other order found.
    pub lost: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Fewer than [`MIN_INCIDENTS`].
    TooFewIncidents,
    /// The suggested order found clearly more incidents within a day.
    Better,
    /// It found clearly fewer.
    Worse,
    /// There is no difference, or one that can be chance.
    Unclear,
}

/// One case of the blind sample, and the orders it was drawn for.
#[derive(Debug, Clone)]
pub struct Drawn<'a> {
    pub case: &'a Case,
    pub orders: Vec<Order>,
}

/// The cases of an installation, ready to be replayed.
pub struct Queue<'a> {
    /// By opening time.
    items: Vec<Item<'a>>,
    misdated: usize,
}

struct Item<'a> {
    case: &'a Case,
    opened: i64,
    /// The case as the suggested order sees it, with its rule and its kind of line.
    waiting: Waiting,
    /// It stood in the queue. Only what the agent closed on its own did not.
    waits: bool,
    handled: bool,
    /// What people say now, if that is malicious or suspicious.
    adverse: Option<Disposition>,
    /// Each time something was said of it, and whether it was malicious or suspicious from
    /// then. This decides what is normal, and there the console listens to everybody: the agent
    /// and automated outcomes too. The store does not say when the agent made up its mind, so
    /// that stands from the beginning. A case is a day old before it counts.
    judged: Vec<(i64, bool)>,
    closed: Option<i64>,
}

impl Item<'_> {
    fn severe(&self) -> bool {
        self.waiting.severe
    }

    /// Was it held to be malicious or suspicious by then?
    fn adverse_at(&self, at: i64) -> bool {
        let known = self.judged.iter().rev().find(|(since, _)| *since <= at);
        known.is_some_and(|(_, adverse)| *adverse)
    }
}

impl<'a> Queue<'a> {
    pub fn new(inputs: &'a RankInputs) -> Self {
        let mut views: HashMap<&str, CaseDecisionView> = HashMap::new();
        for d in &inputs.decisions {
            let view = views.entry(&d.case_id).or_default();
            view.decisions.push(d.clone());
        }
        for o in &inputs.outcomes {
            if let Some(case) = &o.case_id {
                views.entry(case).or_default().outcomes.push(o.clone());
            }
        }
        let mut kinds = Kinds::default();
        let mut items: Vec<Item> = inputs
            .cases
            .iter()
            .map(|case| {
                let all = views.remove(case.id.as_str()).unwrap_or_default();
                let judged = judged(case, &all);
                let mut people = all;
                people
                    .outcomes
                    .retain(|o| o.source != OutcomeSource::Automated);
                let handled = !people.decisions.is_empty()
                    || !people.outcomes.is_empty()
                    || case.assignee.is_some()
                    || case
                        .transcript
                        .iter()
                        .any(|e| e.actor.starts_with("analyst:"));
                let closed = case.state == CaseState::Closed;
                let band = SeverityBand::from_level(&case.trigger.level);
                Item {
                    case,
                    opened: case.opened_at.timestamp_micros(),
                    waiting: Waiting {
                        kind: kinds.of(case),
                        band,
                        severe: band >= SeverityBand::High,
                        opened_at: case.opened_at,
                        ticket: ticket(&case.id),
                    },
                    waits: !closed || handled,
                    handled,
                    adverse: adverse(&people),
                    judged,
                    closed: closed.then(|| {
                        let at = case.state_changed_at.unwrap_or(case.updated_at);
                        at.timestamp_micros()
                    }),
                }
            })
            .collect();
        items.sort_by(|a, b| (a.opened, &a.case.id).cmp(&(b.opened, &b.case.id)));
        // Some detectors take the time from the log line. One machine with its clock a year ahead
        // would otherwise decide when the replay ends. A day's margin is for time zones.
        let latest = inputs
            .read_at
            .map_or(i64::MAX, |at| at.timestamp_micros().saturating_add(DAY));
        let dated = items.partition_point(|i| i.opened <= latest);
        let misdated = items.len() - dated;
        items.truncate(dated);
        Self { items, misdated }
    }

    /// The report, or `None` when there are no cases.
    pub fn report(&self, policy: &RankPolicy) -> Option<RankReport> {
        let (from, to) = self.period(policy)?;
        let items = &self.items[self.items.partition_point(|i| i.opened < from)..];
        // Counted back from the last case, the last seven days are seven, and not parts of eight.
        let days_ago = |i: &Item| (to - i.opened - 1).max(0) / DAY;
        let days: HashSet<i64> = items.iter().map(days_ago).collect();
        let few = items.len() / 50;
        let silence = |&n: &usize| items[n].opened.saturating_sub(items[n - 1].opened) > HISTORY;
        let early = (1..=few).rev().find(silence).map(|n| Early {
            cases: n,
            until: items[n].case.opened_at,
        });
        Some(RankReport {
            volume: Volume {
                first: items.first()?.case.opened_at,
                last: items.last()?.case.opened_at,
                days: days.len(),
                opened: items.len(),
                waited: items.iter().filter(|i| i.waits).count(),
                handled: items.iter().filter(|i| i.handled).count(),
                misdated: self.misdated,
                early,
            },
            replay: self.replayed(policy),
        })
    }

    /// Up to `per_order` cases for each of [`Order::SAMPLED`], at random from all that it put
    /// before the reader in the replays, and then shuffled. The same store always gives the
    /// same sample.
    ///
    /// All replays take part. With one of them, newest first would only give cases from just
    /// before three times of the day, and the form would show what they were drawn for.
    pub fn draw(&self, policy: &RankPolicy, per_order: usize) -> Vec<Drawn<'a>> {
        let Some(span) = self.span(policy) else {
            return Vec::new();
        };
        let runs = self.runs(policy.per_day, span);
        let ticket =
            |salt: &str, i: usize| frame(&[salt.as_bytes(), self.items[i].case.id.as_bytes()]);
        let mut drawn: HashMap<usize, Vec<Order>> = HashMap::new();
        for (o, &order) in Order::ALL.iter().enumerate() {
            if !Order::SAMPLED.contains(&order) {
                continue;
            }
            // Each time a case is read it has a ticket, the same one for all orders. So each
            // order gets a fair draw of its own, but what two orders both show is often drawn
            // for both, which leaves fewer cases to judge.
            let mut readings: Vec<(usize, usize)> = Vec::new();
            for (start, run) in runs.iter().enumerate() {
                let read = (0..self.items.len()).filter(|&i| run[o][i] != NEVER);
                readings.extend(read.map(|i| (start, i)));
            }
            readings.sort_by_cached_key(|&(start, i)| ticket(&format!("garmr rank: {start}"), i));
            let mut wanted = per_order;
            for (_, i) in readings {
                if wanted == 0 {
                    break;
                }
                let orders = drawn.entry(i).or_default();
                if !orders.contains(&order) {
                    orders.push(order);
                    wanted -= 1;
                }
            }
        }
        let mut drawn: Vec<_> = drawn.into_iter().collect();
        drawn.sort_by_cached_key(|(i, _)| ticket("garmr rank: shuffle", *i));
        drawn
            .into_iter()
            .map(|(i, orders)| Drawn {
                case: self.items[i].case,
                orders,
            })
            .collect()
    }

    /// The time that the report is about. It can begin before the first case.
    fn period(&self, policy: &RankPolicy) -> Option<(i64, i64)> {
        let to = self.items.last()?.opened;
        let from = policy.days.map_or(i64::MIN, |days| {
            to.saturating_sub(i64::from(days).saturating_mul(DAY))
        });
        Some((from, to))
    }

    /// From when the reader reads until the last case opened.
    fn span(&self, policy: &RankPolicy) -> Option<(i64, i64)> {
        let (from, to) = self.period(policy)?;
        let from = from.max(self.items.first()?.opened + WARM_UP);
        (from < to).then_some((from, to))
    }

    fn replayed(&self, policy: &RankPolicy) -> Option<Replay> {
        let (from, to) = self.span(policy)?;
        let runs = self.runs(policy.per_day, (from, to));
        let in_a_day = |opened: i64, read_at: i64| read_at != NEVER && read_at - opened <= DAY;
        // Only what can be followed for a whole day counts in "within a day".
        let followed = |i: &Item| i.opened >= from && i.opened + DAY <= to;

        let (inside, outside): (Vec<_>, Vec<_>) = self
            .incidents()
            .into_iter()
            .partition(|cases| followed(&self.items[cases[0]]));
        let incidents: Vec<Incident> = inside
            .iter()
            .map(|cases| {
                let first = &self.items[cases[0]];
                let waits = Order::ALL.iter().enumerate().map(|(o, &order)| {
                    let mut waits: Vec<i64> = runs
                        .iter()
                        .filter_map(|run| cases.iter().map(|&i| run[o][i]).min())
                        .filter(|&at| at != NEVER)
                        .map(|at| at - first.opened)
                        .collect();
                    waits.sort_unstable();
                    Wait {
                        order,
                        hours: waits.get(STARTS / 2).map(|&w| w as f64 / HOUR as f64),
                        read: waits.len(),
                        in_a_day: waits.iter().filter(|&&w| w <= DAY).count(),
                    }
                });
                let malicious = |&i: &usize| self.items[i].adverse == Some(Disposition::Malicious);
                Incident {
                    first_case: first.case.id.clone(),
                    rule_title: first.case.trigger.rule_title.clone(),
                    level: first.case.trigger.level.clone(),
                    opened_at: first.case.opened_at,
                    cases: cases.len(),
                    judged: if cases.iter().any(malicious) {
                        Disposition::Malicious
                    } else {
                        Disposition::Suspicious
                    },
                    waits: waits.collect(),
                }
            })
            .collect();

        let queue: Vec<usize> = (0..self.items.len())
            .filter(|&i| self.items[i].waits && self.items[i].opened >= from)
            .collect();
        let kinds: HashSet<u32> = queue
            .iter()
            .map(|&i| self.items[i].waiting.kind.line)
            .collect();
        let severe: Vec<usize> = queue
            .iter()
            .copied()
            .filter(|&i| self.items[i].severe() && followed(&self.items[i]))
            .collect();
        let adverse: Vec<usize> = queue
            .iter()
            .copied()
            .filter(|&i| self.items[i].adverse.is_some())
            .collect();
        // The suggested order against another, one replay at a time: which incidents did only one
        // of them find?
        let compare = |with: Order| {
            let (mut gained, mut lost) = (0, 0);
            for (run, cases) in runs
                .iter()
                .flat_map(|run| inside.iter().map(move |c| (run, c)))
            {
                let opened = self.items[cases[0]].opened;
                let found = |order: Order| {
                    let read = &run[order as usize];
                    cases.iter().any(|&i| in_a_day(opened, read[i]))
                };
                match (found(Order::Suggested), found(with)) {
                    (true, false) => gained += 1,
                    (false, true) => lost += 1,
                    _ => {}
                }
            }
            let mean = |n: i32| f64::from(n) / STARTS as f64;
            Comparison {
                with,
                verdict: verdict(inside.len(), mean(gained), mean(lost)),
                gained: mean(gained),
                lost: mean(lost),
            }
        };
        // The mean over the replays of the share of `of` that `hit` holds for.
        let share = |of: &[usize], o: usize, hit: &dyn Fn(usize, i64) -> bool| {
            let hits = |run: &Vec<Vec<i64>>| of.iter().filter(|&&i| hit(i, run[o][i])).count();
            let all: usize = runs.iter().map(hits).sum();
            (!of.is_empty()).then(|| all as f64 / (of.len() * STARTS) as f64)
        };
        let orders = Order::ALL
            .iter()
            .enumerate()
            .map(|(o, &order)| {
                let found: usize = incidents.iter().map(|i| i.waits[o].in_a_day).sum();
                let seen: usize = runs
                    .iter()
                    .map(|run| {
                        let read = queue.iter().filter(|&&i| run[o][i] != NEVER);
                        read.map(|&i| self.items[i].waiting.kind.line)
                            .collect::<HashSet<_>>()
                            .len()
                    })
                    .sum();
                OrderResult {
                    order,
                    incidents_in_a_day: found as f64 / STARTS as f64,
                    severe_in_a_day: share(&severe, o, &|i, at| in_a_day(self.items[i].opened, at)),
                    kinds_seen: seen as f64 / (kinds.len().max(1) * STARTS) as f64,
                    adverse_read: share(&adverse, o, &|_, at| at != NEVER),
                }
            })
            .collect();
        Some(Replay {
            from: self.time(from),
            to: self.time(to),
            per_day: policy.per_day,
            orders,
            result: [Order::Newest, Order::Severity].map(compare).to_vec(),
            incidents,
            incidents_outside: outside.len(),
            oldest_closed: self
                .items
                .iter()
                .filter(|i| i.closed.is_some())
                .map(|i| i.case.updated_at)
                .min(),
            new_texts: self.new_texts(from),
        })
    }

    fn time(&self, micros: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_micros(micros).unwrap_or_default()
    }

    /// All replays, side by side.
    fn runs(&self, per_day: usize, span: (i64, i64)) -> Vec<Vec<Vec<i64>>> {
        std::thread::scope(|s| {
            let runs: Vec<_> = (0..STARTS)
                .map(|start| s.spawn(move || self.read(per_day, span, start)))
                .collect();
            runs.into_iter()
                .map(|run| run.join().expect("a replay does not panic"))
                .collect()
        })
    }

    /// One replay: when each case was read, per order, or [`NEVER`].
    fn read(&self, per_day: usize, (from, to): (i64, i64), start: usize) -> Vec<Vec<i64>> {
        let mut read_at = vec![vec![NEVER; self.items.len()]; Order::ALL.len()];
        let mut unread: Vec<Vec<usize>> = vec![Vec::new(); Order::ALL.len()];
        let mut next = self.items.partition_point(|i| i.opened < from);
        // The first sitting is within eight hours.
        let first = from + BETWEEN_SITTINGS - start as i64 * BETWEEN_STARTS;
        // Cases read after so many sittings: 50 a day is 17, 17 and 16.
        let slots = |sittings: i64| (per_day * sittings as usize).div_ceil(SITTINGS_A_DAY);
        // What has been read with each order, the oldest first.
        let mut read: Vec<Vec<Read>> = vec![Vec::new(); Order::ALL.len()];
        let mut sitting = 0;
        loop {
            let at = first + sitting * BETWEEN_SITTINGS;
            let arrived = self.items.partition_point(|i| i.opened <= at).max(next);
            for queue in &mut unread {
                queue.extend((next..arrived).filter(|&i| self.items[i].waits));
            }
            next = arrived;
            let n = slots(sitting + 1) - slots(sitting);
            // All orders read equally many cases, so their queues are always equally long.
            if !unread[0].is_empty() {
                let all = self.counts(at, false);
                let closed = self.counts(at, true);
                for (o, &order) in Order::ALL.iter().enumerate() {
                    let history = match order {
                        Order::SuggestedClosedOnly => &closed,
                        _ => &all,
                    };
                    for i in self.sit(order, history, &mut unread[o], n, &read[o], at) {
                        read_at[o][i] = at;
                        let w = &self.items[i].waiting;
                        read[o].push(Read {
                            at: self.time(at),
                            kind: w.kind,
                            severe: w.severe,
                        });
                    }
                }
            }
            if at > to {
                return read_at;
            }
            sitting += 1;
            if let (true, Some(item)) = (unread[0].is_empty(), self.items.get(next)) {
                // Skip the quiet sittings, so that one case from 1970 does not cost 50 years.
                let wait =
                    (item.opened - first + BETWEEN_SITTINGS - 1).div_euclid(BETWEEN_SITTINGS);
                sitting = sitting.max(wait);
            }
        }
    }

    /// What is normal at this time: the cases of two weeks up to yesterday, but not those
    /// that were held to be malicious or suspicious. As [`History::of`], without a look at
    /// every case at every sitting.
    fn counts(&self, at: i64, closed_only: bool) -> History {
        let from = self
            .items
            .partition_point(|i| i.opened < at - LAG - HISTORY);
        let to = self.items.partition_point(|i| i.opened <= at - LAG);
        let mut history = History::default();
        for item in &self.items[from..to] {
            let closed = item.closed.is_some_and(|closed| closed <= at);
            if !item.adverse_at(at) && (closed || !closed_only) {
                history.count(item.waiting.kind);
            }
        }
        history
    }

    /// Take the next `n` cases out of `unread`, which is sorted.
    fn sit(
        &self,
        order: Order,
        history: &History,
        unread: &mut Vec<usize>,
        n: usize,
        read: &[Read],
        at: i64,
    ) -> Vec<usize> {
        if matches!(order, Order::Suggested | Order::SuggestedClosedOnly) {
            let now = self.time(at);
            let waiting: Vec<Waiting> = unread.iter().map(|&i| self.items[i].waiting).collect();
            let order = ReadingOrder::new(&waiting, history, Sitting::after(read, now), now);
            let next: Vec<usize> = order.take(n).map(|(w, _)| w).collect();
            let cases = next.iter().map(|&w| unread[w]).collect();
            // No case has this number, so it can mark what is gone.
            for w in next {
                unread[w] = usize::MAX;
            }
            unread.retain(|&i| i != usize::MAX);
            return cases;
        }
        take(unread, n, |&i| {
            let item = &self.items[i];
            let first = match order {
                Order::Newest => 0,
                Order::Severity => SeverityBand::Critical as u64 - item.waiting.band as u64,
                _ => history.commonness(item.waiting.kind),
            };
            (first, Reverse(item.opened), i)
        })
    }

    /// Cases judged malicious or suspicious, grouped into incidents, each sorted by time.
    /// Cases belong together if somebody linked them, if they opened within an hour of each
    /// other, or within a day on the same host or from the same address. That joins too much
    /// rather than too little. One attack counted as five would look like proof.
    fn incidents(&self) -> Vec<Vec<usize>> {
        let adverse: Vec<usize> = (0..self.items.len())
            .filter(|&i| self.items[i].adverse.is_some())
            .collect();
        let by_id: HashMap<&str, usize> = adverse
            .iter()
            .enumerate()
            .map(|(a, &i)| (self.items[i].case.id.as_str(), a))
            .collect();
        // `group[a]` leads to the first case of a's incident.
        let mut group: Vec<usize> = (0..adverse.len()).collect();
        fn first(group: &[usize], mut a: usize) -> usize {
            while group[a] != a {
                a = group[a];
            }
            a
        }
        let mut join = |a: usize, b: usize| {
            let (a, b) = (first(&group, a), first(&group, b));
            group[a.max(b)] = a.min(b);
        };
        // The latest case of all, and per machine: a host and an address with the same name
        // are the same one.
        let mut latest: HashMap<&str, (usize, i64)> = HashMap::new();
        for (a, &i) in adverse.iter().enumerate() {
            let item = &self.items[i];
            for linked in &item.case.linked_cases {
                if let Some(&b) = by_id.get(linked.as_str()) {
                    join(a, b);
                }
            }
            let event = &item.case.trigger.event;
            let host = Some(&*event.host).filter(|h| !matches!(*h, "" | "-" | "unknown"));
            let address = event.src_ip().filter(|a| !a.is_empty());
            for (machine, within) in [(Some(""), HOUR), (host, DAY), (address, DAY)] {
                let Some(machine) = machine else { continue };
                if let Some((b, opened)) = latest.insert(machine, (a, item.opened)) {
                    if item.opened - opened <= within {
                        join(a, b);
                    }
                }
            }
        }
        let mut incidents: Vec<Vec<usize>> = vec![Vec::new(); adverse.len()];
        for (a, &i) in adverse.iter().enumerate() {
            incidents[first(&group, a)].push(i);
        }
        incidents.retain(|cases| !cases.is_empty());
        incidents
    }

    /// Share of the replayed cases whose text their rule had not shown in two weeks.
    fn new_texts(&self, from: i64) -> f64 {
        let mut seen: HashMap<u32, i64> = HashMap::new();
        let (mut new, mut all) = (0, 0);
        for item in &self.items {
            let before = seen.insert(item.waiting.kind.line, item.opened);
            if item.opened >= from {
                all += 1;
                new += usize::from(before.is_none_or(|t| item.opened - t > HISTORY));
            }
        }
        f64::from(new as u32) / f64::from((all as u32).max(1))
    }
}

/// What the records say of a case, if that is malicious or suspicious. An outcome outranks a
/// decision, as in [`garmr_core::resolve_trusted`].
fn adverse(view: &CaseDecisionView) -> Option<Disposition> {
    let outcome = current_outcome(&view.outcomes).map(|o| o.disposition);
    let said = outcome.or_else(|| current_decision(&view.decisions).map(|d| d.disposition));
    said.filter(|d| is_dangerous(*d))
}

/// Whether a case was held to be malicious or suspicious, at each time something was said.
/// A later record often confirms or withdraws an earlier one, and at a sitting in between
/// only the earlier one was known.
fn judged(case: &Case, view: &CaseDecisionView) -> Vec<(i64, bool)> {
    let decided = view.decisions.iter().map(|d| d.created_at);
    let mut times: Vec<_> = decided
        .chain(view.outcomes.iter().map(|o| o.created_at))
        .collect();
    times.sort_unstable();
    times.dedup();
    let known_at = |at| {
        let mut known = view.clone();
        known.decisions.retain(|d| d.created_at <= at);
        known.outcomes.retain(|o| o.created_at <= at);
        known
    };
    let by_agent = case.verdict.as_ref().map(|v| v.disposition);
    let by_agent = by_agent.map(|d| (i64::MIN, is_dangerous(d)));
    let said = times
        .into_iter()
        .map(|at| (at.timestamp_micros(), adverse(&known_at(at)).is_some()));
    by_agent.into_iter().chain(said).collect()
}

/// Take the `n` cases with the lowest `place` out of `from`.
fn take<K: Ord>(from: &mut Vec<usize>, n: usize, place: impl Fn(&usize) -> K) -> Vec<usize> {
    if n >= from.len() {
        return std::mem::take(from);
    }
    from.select_nth_unstable_by_key(n, place);
    let rest = from.split_off(n);
    std::mem::replace(from, rest)
}

/// What `gained` against `lost` says about the two orders.
///
/// Both are counted in single replays. Newest first finds many incidents in one replay of nine,
/// by luck of the hour. Were the orders compared per incident over all nine, each of those would
/// weigh as much as an incident that the suggested order always finds.
fn verdict(incidents: usize, gained: f64, lost: f64) -> Verdict {
    if incidents < MIN_INCIDENTS {
        Verdict::TooFewIncidents
    } else if clearly(gained, lost) {
        Verdict::Better
    } else if clearly(lost, gained) {
        Verdict::Worse
    } else {
        Verdict::Unclear
    }
}

/// Is `ahead` against `behind` more than chance? A sign test on what only one of two orders found
/// (McNemar's test). Were they equally good, a fair coin would decide each of these, and would
/// come this far from half in either direction less than one time in twenty. 1.96 is that limit
/// for the normal curve, and the 1 corrects for using a curve where there are whole incidents.
fn clearly(ahead: f64, behind: f64) -> bool {
    ahead - behind - 1.0 > 1.96 * (ahead + behind).sqrt()
}

#[cfg(test)]
mod tests;
