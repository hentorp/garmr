// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Events dated ahead of the server clock.
//!
//! The event time is whatever the sender wrote. One dated a year ahead is inside
//! every correlation window from now until that year has passed, so its rule fires
//! again each time the re-alert period runs out. It also outlives retention and sits
//! on top of every "latest events" list. A device with its clock or time zone wrong
//! does this by accident, and anyone who may send an event can do it on purpose.
//!
//! So such an event gets the time it was received, and what the sender wrote is kept
//! in [`ORIGINAL_TS_FIELD`] where an investigation can find it.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use garmr_core::{metrics, Event};

/// Field holding the time the sender gave, in RFC 3339.
pub const ORIGINAL_TS_FIELD: &str = "original_ts";

/// How far ahead of the server clock an event may be dated. Two machines that keep
/// time with NTP differ by far less; this leaves room for one that drifts.
pub const MAX_AHEAD: Duration = Duration::minutes(5);

/// Give every event dated more than [`MAX_AHEAD`] after `now` the time `now`. Returns
/// how many there were.
///
/// The event id is computed from the time, so a batch that is sent twice has other ids
/// the second time and `ingest.dedup_recent` does not recognise these events.
pub fn clamp(events: &mut [Event], now: DateTime<Utc>) -> usize {
    let mut n = 0;
    for e in events.iter_mut().filter(|e| e.ts > now + MAX_AHEAD) {
        e.fields
            .insert(ORIGINAL_TS_FIELD.to_string(), original(e.ts));
        e.ts = now;
        n += 1;
    }
    count("pipeline", n);
    n
}

pub(crate) fn original(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub(crate) fn count(path: &'static str, n: usize) {
    if n > 0 {
        metrics::registry()
            .ingest_future_clamped_total
            .add(&[("path", path)], n as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_future_event_gets_the_receive_time_and_keeps_what_was_written() {
        let now: DateTime<Utc> = "2026-10-01T12:00:00Z".parse().unwrap();
        let at = |ts: DateTime<Utc>| {
            let mut e = crate::syslog::parse_line("<13>x", "prod");
            e.ts = ts;
            e
        };
        let mut events = vec![
            at(now - Duration::days(400)),
            at(now + Duration::minutes(5)),
            at(now + Duration::days(365)),
        ];
        assert_eq!(clamp(&mut events, now), 1);
        // Old events are history being imported, and a little ahead is clock drift.
        assert_eq!(events[0].ts, now - Duration::days(400));
        assert_eq!(events[1].ts, now + Duration::minutes(5));
        assert!(events[1].field(ORIGINAL_TS_FIELD).is_none());
        assert_eq!(events[2].ts, now);
        assert_eq!(
            events[2].field(ORIGINAL_TS_FIELD),
            Some("2027-10-01T12:00:00.000000Z")
        );
    }
}
