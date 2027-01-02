// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Moments, as a person says them: "Today 11:14", "Yesterday 23:40", "2 Jan 11:14".
//!
//! The server sends UTC down to the nanosecond, which nobody reads and everybody
//! has to convert. Every view shows the reader's own clock instead, and keeps the
//! exact moment with its zone one hover away. [`words`] is pure; only reading the
//! browser's clock touches JavaScript.

use leptos::prelude::*;

/// A moment on the reader's own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub year: i32,
    /// 1 to 12.
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// How much of the clock to show. Seconds tell the events of a log apart; for
/// anything a person did they are noise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precision {
    Minute,
    Second,
}

/// Days since 1970-01-01, so that "yesterday" also holds on the first of a month.
fn day_number(c: Clock) -> i64 {
    let y = i64::from(c.year) - i64::from(c.month <= 2);
    let era = y.div_euclid(400);
    let of_era = y.rem_euclid(400);
    let month = (i64::from(c.month) + 9) % 12;
    let of_year = (153 * month + 2) / 5 + i64::from(c.day) - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// The moment in words, seen from `now`.
pub fn words(at: Clock, now: Clock, precision: Precision) -> String {
    let time = match precision {
        Precision::Minute => format!("{:02}:{:02}", at.hour, at.minute),
        Precision::Second => format!("{:02}:{:02}:{:02}", at.hour, at.minute, at.second),
    };
    let month = MONTHS
        .get((at.month as usize).wrapping_sub(1))
        .copied()
        .unwrap_or("");
    match day_number(now) - day_number(at) {
        0 => format!("Today {time}"),
        1 => format!("Yesterday {time}"),
        _ if at.year == now.year => format!("{} {month} {time}", at.day),
        _ => format!("{} {month} {} {time}", at.day, at.year),
    }
}

/// The reader's offset from UTC, as it is written: "UTC+01:00".
pub fn zone(offset_minutes: i32) -> String {
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let a = offset_minutes.abs();
    format!("UTC{sign}{:02}:{:02}", a / 60, a % 60)
}

fn date(ms: f64) -> js_sys::Date {
    js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms))
}

fn clock(d: &js_sys::Date) -> Clock {
    Clock {
        year: d.get_full_year() as i32,
        month: d.get_month() + 1,
        day: d.get_date(),
        hour: d.get_hours(),
        minute: d.get_minutes(),
        second: d.get_seconds(),
    }
}

/// Minutes the reader's clock is ahead of UTC at that moment.
fn offset(d: &js_sys::Date) -> i32 {
    // JavaScript counts the other way: minutes to add to local time to reach UTC.
    -(d.get_timezone_offset() as i32)
}

/// The timestamp with its zone. The event store keeps UTC without saying so
/// ("2027-01-02T10:13:29.829051"), and a browser takes such a moment for local
/// time, which is an hour or two wrong in half of Europe.
fn zoned(iso: &str) -> String {
    // Past the date, whose dashes are no zone.
    let time = iso.get(10..).unwrap_or("");
    if time.contains(':') && !time.contains(['Z', 'z', '+', '-']) {
        format!("{}Z", iso.trim_end().replacen(' ', "T", 1))
    } else {
        iso.into()
    }
}

/// A server timestamp in epoch milliseconds, or nothing if it is not one.
pub fn parse(iso: &str) -> Option<i64> {
    // The console is also handed words here ("never"), and Date.parse would make
    // a year out of some of them.
    if !iso.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let t = js_sys::Date::parse(&zoned(iso));
    (!t.is_nan()).then_some(t as i64)
}

/// An epoch-millisecond moment in words.
pub fn ms(at: i64, precision: Precision) -> String {
    let now = js_sys::Date::new_0();
    words(clock(&date(at as f64)), clock(&now), precision)
}

/// A server timestamp in words, for a sentence or a label. What is not a
/// timestamp is shown as it came; nothing at all is a dash.
pub fn text(iso: &str) -> String {
    if iso.is_empty() {
        return "—".into();
    }
    parse(iso).map_or_else(|| iso.to_string(), |t| ms(t, Precision::Minute))
}

/// The same words in the middle of a sentence: "opened today 11:14".
fn inside(said: &str) -> String {
    said.replacen("Today", "today", 1)
        .replacen("Yesterday", "yesterday", 1)
}

/// [`text`] for the middle of a sentence.
pub fn text_inside(iso: &str) -> String {
    inside(&text(iso))
}

/// [`ms`] for the middle of a sentence.
pub fn ms_inside(at: i64, precision: Precision) -> String {
    inside(&ms(at, precision))
}

/// The exact moment with its zone, for the hover.
fn exact(at: i64) -> String {
    let d = date(at as f64);
    let c = clock(&d);
    format!(
        "{}-{:02}-{:02} {:02}:{:02}:{:02}, {}",
        c.year,
        c.month,
        c.day,
        c.hour,
        c.minute,
        c.second,
        zone(offset(&d))
    )
}

fn element(iso: &str, precision: Precision) -> AnyView {
    match parse(iso) {
        Some(at) => view! {
            <time class="when" datetime=zoned(iso) title=exact(at)>{ms(at, precision)}</time>
        }
        .into_any(),
        None => view! { <span class="when">{text(iso)}</span> }.into_any(),
    }
}

/// A server timestamp to read, with the exact moment on hover.
pub fn when(iso: &str) -> AnyView {
    element(iso, Precision::Minute)
}

/// The same, to the second: for log events, which come many to the minute.
pub fn when_exact(iso: &str) -> AnyView {
    element(iso, Precision::Second)
}

/// Which clock the console shows, for the places where somebody types a time.
pub fn zone_label() -> String {
    format!("Your clock, {}", zone(offset(&js_sys::Date::new_0())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> Clock {
        Clock {
            year,
            month,
            day,
            hour,
            minute,
            second: 7,
        }
    }

    #[test]
    fn a_moment_is_said_the_way_a_person_says_it() {
        let now = at(2027, 1, 2, 12, 0);
        let say = |c| words(c, now, Precision::Minute);
        assert_eq!(say(at(2027, 1, 2, 11, 14)), "Today 11:14");
        assert_eq!(say(at(2027, 1, 1, 23, 40)), "Yesterday 23:40");
        assert_eq!(say(at(2026, 12, 31, 9, 5)), "31 Dec 2026 09:05");
        let summer = at(2026, 8, 15, 12, 0);
        assert_eq!(
            words(at(2026, 6, 3, 8, 30), summer, Precision::Minute),
            "3 Jun 08:30"
        );
    }

    /// Two moments on either side of midnight are a day apart however close they
    /// are, and the turn of a month or a year does not hide it.
    #[test]
    fn yesterday_holds_across_months_and_years() {
        let say = |c, now| words(c, now, Precision::Minute);
        assert_eq!(
            say(at(2026, 12, 31, 23, 59), at(2027, 1, 1, 0, 1)),
            "Yesterday 23:59"
        );
        assert_eq!(
            say(at(2028, 2, 29, 10, 0), at(2028, 3, 1, 10, 0)),
            "Yesterday 10:00"
        );
        assert_eq!(
            say(at(2027, 2, 27, 10, 0), at(2027, 3, 1, 10, 0)),
            "27 Feb 10:00"
        );
    }

    /// A source with a fast clock sends events from tomorrow. They are dated, not
    /// called today's.
    #[test]
    fn a_moment_ahead_of_now_is_dated() {
        assert_eq!(
            words(
                at(2027, 1, 3, 0, 5),
                at(2027, 1, 2, 23, 59),
                Precision::Minute
            ),
            "3 Jan 00:05"
        );
    }

    #[test]
    fn log_events_carry_their_seconds() {
        let now = at(2027, 1, 2, 12, 0);
        assert_eq!(
            words(at(2027, 1, 2, 11, 14), now, Precision::Second),
            "Today 11:14:07"
        );
    }

    /// The event store leaves the zone out, and it is always UTC.
    #[test]
    fn a_moment_without_a_zone_is_utc() {
        assert_eq!(
            zoned("2027-01-02T10:13:29.829051"),
            "2027-01-02T10:13:29.829051Z"
        );
        assert_eq!(zoned("2027-01-02 10:13:29"), "2027-01-02T10:13:29Z");
        for said in [
            "2027-01-02T10:13:29Z",
            "2027-01-02T10:13:29+01:00",
            "2027-01-02T10:13:29-03:30",
            "2027-01-02",
            "never",
            "",
        ] {
            assert_eq!(zoned(said), said);
        }
    }

    #[test]
    fn a_zone_is_written_with_its_sign() {
        assert_eq!(zone(60), "UTC+01:00");
        assert_eq!(zone(0), "UTC+00:00");
        assert_eq!(zone(-210), "UTC-03:30");
    }
}
