// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Events that come after the rules have looked at their time.
//!
//! A rule looks back from now, most of them half an hour. A source that was cut off sends
//! what it has kept once it gets through again, dated when it happened, and an attack
//! from then would be in no window. The same goes for what had come in just before garmr
//! itself stopped for a while. So the rules are run again over the windows that would
//! have had those events in them.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use garmr_core::{Detection, Event};
use garmr_store::Store;

use crate::{CorrelationEngine, Rule};

/// The scheduled runs allow for this much delay.
pub(crate) const DELAY_US: i64 = 600 * 1_000_000;
/// Older than this is history that somebody loads, and not news.
const OLDEST_US: i64 = 7 * 86_400 * 1_000_000;
/// Times are kept to this precision.
const SLOT_US: i64 = 300 * 1_000_000;
/// The names come from whoever sends, so there has to be a limit.
const MOST: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sender {
    pub source: String,
    pub service: String,
    pub log_type: String,
}

/// When events happened that came in late, and who sent them.
#[derive(Default)]
pub struct LateEvents(Mutex<BTreeSet<(i64, Sender)>>);

impl LateEvents {
    pub const fn new() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }

    /// Take down which of these, just stored, are late.
    pub fn note(&self, events: &[Event], now: DateTime<Utc>) {
        let now_us = now.timestamp_micros();
        for e in events {
            let ts = e.ts.timestamp_micros();
            if now_us - ts > DELAY_US {
                self.add(
                    ts,
                    Sender {
                        source: e.source.to_string(),
                        service: e.service.to_string(),
                        log_type: e.log_type.to_string(),
                    },
                    now,
                );
            }
        }
    }

    /// `sender` was last heard at `last`, before garmr was stopped. The rules may not have
    /// been run since.
    pub fn stopped(&self, last: DateTime<Utc>, sender: &Sender, now: DateTime<Utc>) {
        let last = last.timestamp_micros();
        for slots in 0..4 {
            self.add(last - slots * SLOT_US, sender.clone(), now);
        }
    }

    fn add(&self, ts: i64, sender: Sender, now: DateTime<Utc>) {
        if now.timestamp_micros() - ts > OLDEST_US {
            return;
        }
        let mut late = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if late.len() < MOST {
            late.insert((ts.div_euclid(SLOT_US), sender));
        }
    }

    fn take(&self) -> BTreeSet<(i64, Sender)> {
        std::mem::take(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The windows still to look at: when each ends, and the rule it is for.
#[derive(Default)]
pub struct Windows(BTreeSet<(i64, usize)>);

impl Windows {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// How far back a scheduled run of the rule reaches.
fn reach_us(rule: &Rule) -> i64 {
    (rule.window_secs().max(rule.schedule_secs) as i64 * 1_000_000).max(SLOT_US)
}

/// The windows of a rule that have all of a slot in them and are over by `now_us`. The
/// scheduled runs see to the later ones.
fn windows_with(slot: i64, reach: i64, now_us: i64) -> impl Iterator<Item = i64> {
    let (from, to) = (slot * SLOT_US, (slot + 1) * SLOT_US);
    // A quarter of a window apart, so that what belongs together is in one of them.
    let step = (reach / 4).max(SLOT_US);
    let first = (to + step - 1).div_euclid(step) * step;
    (first..)
        .step_by(step as usize)
        .take_while(move |end| *end < now_us && end - reach <= from)
}

impl CorrelationEngine {
    /// Run the rules that read `late` events over the windows they belong in, for about
    /// as long as `budget`. What there is no time for is left in `windows` for the next
    /// call.
    pub async fn run_late(
        &self,
        store: &Store,
        late: &LateEvents,
        windows: &mut Windows,
        reads: impl Fn(&Rule, &Sender) -> bool,
        now: DateTime<Utc>,
        budget: Duration,
    ) -> Vec<Detection> {
        let now_us = now.timestamp_micros();
        for (slot, sender) in late.take() {
            for (n, rule) in self.rules().iter().enumerate() {
                if reads(rule, &sender) {
                    let ends = windows_with(slot, reach_us(rule), now_us);
                    windows.0.extend(ends.map(|end| (end, n)));
                }
            }
        }
        windows.0.retain(|(end, _)| now_us - end <= OLDEST_US);

        let started = Instant::now();
        let mut out = Vec::new();
        let mut failed: BTreeSet<(i64, usize)> = BTreeSet::new();
        // The newest first.
        while started.elapsed() < budget {
            let Some((end, n)) = windows.0.pop_last() else {
                break;
            };
            let rule = &self.rules()[n];
            if failed.iter().any(|(_, f)| *f == n) {
                failed.insert((end, n));
                continue;
            }
            match self
                .run_rule(store, rule, end - reach_us(rule), end, now)
                .await
            {
                Ok(mut found) => {
                    for d in &mut found {
                        d.event.ts = DateTime::from_timestamp_micros(end).unwrap_or(now);
                    }
                    out.extend(found);
                }
                Err(e) => {
                    tracing::warn!(rule = %rule.id, error = %e, "correlation rule failed on late events (will retry)");
                    failed.insert((end, n));
                }
            }
        }
        windows.0.extend(failed);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60 * 1_000_000;

    fn ends(slot_min: i64, reach_min: i64, now_min: i64) -> Vec<i64> {
        windows_with(slot_min * MIN / SLOT_US, reach_min * MIN, now_min * MIN)
            .map(|us| us / MIN)
            .collect()
    }

    #[test]
    fn a_late_event_is_in_every_window_that_is_looked_at_again() {
        // Every 7.5 minutes, from when the slot is over until it is out of the window.
        assert_eq!(ends(600, 30, 10_000), [607, 615, 622, 630]);
        // A rule that looks back no longer than a slot still looks at it.
        assert_eq!(ends(600, 5, 10_000), [605]);
        assert_eq!(ends(605, 6, 10_000), [610]);
        // The scheduled runs take over where now is.
        assert_eq!(ends(600, 30, 616), [607, 615]);
        assert_eq!(ends(600, 24 * 60, 616), Vec::<i64>::new());
    }

    #[test]
    fn only_what_is_late_and_no_history_is_kept() {
        let now = Utc::now();
        let sender = Sender {
            source: "linux".into(),
            service: "sshd".into(),
            log_type: "system".into(),
        };
        let late = LateEvents::new();
        let event = |minutes: i64| Event {
            ts: now - chrono::Duration::minutes(minutes),
            host: "h".into(),
            service: "sshd".into(),
            source: "linux".into(),
            environment: "test".into(),
            severity: "info".into(),
            log_type: "system".into(),
            message: "m".into(),
            fields: Default::default(),
        };
        late.note(&[event(-5), event(0), event(9), event(8 * 24 * 60)], now);
        assert!(late.take().is_empty());
        late.note(&[event(11), event(11), event(3000)], now);
        assert_eq!(late.take().len(), 2);
        late.stopped(now, &sender, now);
        assert_eq!(late.take().len(), 4);
    }
}
