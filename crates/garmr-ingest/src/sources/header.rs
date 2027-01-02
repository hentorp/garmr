// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The text in front of a vendor payload.
//!
//! Appliances do not send one syslog header format. Observed and documented
//! variants include no header at all, a bare hostname, BSD time with or without
//! a year, a zone name or a device id, ISO time, and RFC 5424 — and a relay may
//! prepend a second header of its own. The general syslog parser reads several of
//! these as part of the message, so they are read here instead.
//!
//! This is also the gate for recognising a payload at all: [`parse`] returns
//! `None` for anything that is not purely a header, which is what stops a marker
//! in the middle of another program's message from being taken for a payload.

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};

use crate::normalize;

#[derive(Default, Debug)]
pub(super) struct Header {
    pub ts: Option<DateTime<Utc>>,
    pub host: Option<String>,
}

/// Longest text accepted as a header.
const MAX_HEADER: usize = 300;

/// Read `head` — everything before the payload marker — as a syslog header.
pub(super) fn parse(head: &str) -> Option<Header> {
    if head.len() > MAX_HEADER {
        return None;
    }
    let (has_pri, rest) = strip_pri(head);
    let tokens: Vec<&str> = rest.split_whitespace().collect();

    // RFC 5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD [BOM]
    if has_pri && tokens.len() >= 7 && tokens[0] == "1" {
        let ts = match tokens[1] {
            "-" => None,
            t => Some(DateTime::parse_from_rfc3339(t).ok()?.with_timezone(&Utc)),
        };
        let sd = tokens[6];
        if !(sd.starts_with('-') || sd.starts_with('[')) {
            return None;
        }
        return Some(Header {
            ts,
            host: (tokens[2] != "-").then(|| tokens[2].to_string()),
        });
    }

    let now = Utc::now();
    let mut out = Header::default();
    let (mut i, mut hosts, mut stamps, mut tags) = (0, 0, 0, 0);
    while i < tokens.len() {
        let t = tokens[i];
        if t == ":" {
            i += 1;
        } else if let Some((ts, used)) = stamp(&tokens[i..], now) {
            stamps += 1;
            if stamps > 2 {
                return None;
            }
            // The LAST stamp is the device's own; an earlier one is a relay's.
            out.ts = Some(ts);
            hosts = 0;
            i += used;
        } else if hosts == 0 && is_host(t.trim_end_matches(':')) {
            hosts = 1;
            out.host = Some(t.trim_end_matches(':').to_string());
            i += 1;
        } else if tags == 0 && t.ends_with(':') {
            // One program tag ("fortigate:", "CEF[12]:") may follow the host.
            tags = 1;
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

fn strip_pri(s: &str) -> (bool, &str) {
    let s = s.trim_start();
    if let Some((pri, rest)) = s.strip_prefix('<').and_then(|r| r.split_once('>')) {
        if (1..=3).contains(&pri.len()) && pri.bytes().all(|b| b.is_ascii_digit()) {
            return (true, rest);
        }
    }
    (false, s)
}

/// A hostname, an address, or a hostname/address pair some devices print.
fn is_host(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
}

/// A timestamp at the front of `tokens`, and how many tokens it took.
pub(super) fn stamp(tokens: &[&str], now: DateTime<Utc>) -> Option<(DateTime<Utc>, usize)> {
    let first = tokens.first()?;
    if first.as_bytes().first()?.is_ascii_digit() && first.contains('T') {
        return normalize::timestamp(first.trim_end_matches(':'), now).map(|t| (t, 1));
    }
    if !MONTHS.contains(first) {
        return None;
    }
    let day = tokens.get(1)?;
    // "Mmm dd yyyy hh:mm:ss" (Cisco `logging timestamp`) or "Mmm dd hh:mm:ss".
    let (year, clock, mut used) = match tokens.get(2)?.parse::<i32>() {
        Ok(y) => (Some(y), tokens.get(3)?, 4),
        Err(_) => (None, tokens.get(2)?, 3),
    };
    let clock = clock.trim_end_matches(':');
    let read = |y: i32| {
        NaiveDateTime::parse_from_str(
            &format!("{first} {day} {y} {clock}"),
            "%b %d %Y %H:%M:%S%.f",
        )
        .ok()
    };
    let naive = match year {
        Some(y) => read(y)?,
        // No year: this year, or last year for a December line read in January.
        None => read(now.year())
            .filter(|t| *t <= now.naive_utc() + chrono::Duration::days(2))
            .or_else(|| read(now.year() - 1))?,
    };
    // A zone name, when present, is glued to a colon ("… 09:36:50 UTC:") — except
    // in CEF's `rt`, where a bare GMT/UTC ends the value. Only UTC is unambiguous
    // — "CST" is three different zones — so any other name reads as no zone.
    let zone = tokens.get(used).and_then(|t| match t.strip_suffix(':') {
        Some(z) if (3..=5).contains(&z.len()) && z.bytes().all(|b| b.is_ascii_uppercase()) => {
            Some(z)
        }
        None if matches!(*t, "UTC" | "GMT") => Some(*t),
        _ => None,
    });
    if zone.is_some() {
        used += 1;
    }
    let ts = match zone {
        Some("UTC" | "GMT") => naive.and_utc(),
        _ => normalize::zoneless(naive, now),
    };
    Some((ts, used))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_documented_header_shape_is_read() {
        for (head, host) in [
            ("", None),
            ("<166>", None),
            ("<166>: ", None),
            ("<189>fw01 ", Some("fw01")),
            ("<166>Apr 15 2013 09:36:50: ", None),
            ("<166>Apr 15 2013 09:36:50 EDT: ", None),
            ("Apr 24 2013 16:00:28 INT-FW01 : ", Some("INT-FW01")),
            ("Jan  2 10:00:00 10.1.1.1 ", Some("10.1.1.1")),
            ("<166>2018-06-27T12:17:46Z asa : ", Some("asa")),
            (
                "Jan  2 10:00:00 relay Jan 02 2026 10:00:00 asa01 : ",
                Some("asa01"),
            ),
            (
                "<14>1 2026-01-01T00:00:00Z pa-220 app - - - ",
                Some("pa-220"),
            ),
            ("Dec 27 11:15:40 FGT-A-LOG ", Some("FGT-A-LOG")),
            ("Jan  2 10:00:00 fw01 fortigate: ", Some("fw01")),
        ] {
            let h = parse(head).unwrap_or_else(|| panic!("{head:?} is a header"));
            assert_eq!(h.host.as_deref(), host, "{head:?}");
        }
    }

    #[test]
    fn another_programs_message_is_not_a_header() {
        // Guards: a marker reached through attacker-controlled text (an SSH
        // username, a URL) being taken for the start of a firewall's payload.
        for head in [
            "<38>Jan  2 10:00:00 web01 sshd[12]: Invalid user ",
            "Jan  2 10:00:00 web01 nginx: GET /?q=",
            "user says ",
        ] {
            assert!(parse(head).is_none(), "{head:?}");
        }
    }

    #[test]
    fn a_utc_stamp_is_exact_and_a_december_line_is_last_years() {
        let h = parse("<166>Apr 15 2013 09:36:50 UTC: ").unwrap();
        assert_eq!(h.ts.unwrap().to_rfc3339(), "2013-04-15T09:36:50+00:00");
        // Whatever today is, a year-less line is never dated in the future.
        for m in MONTHS {
            let h = parse(&format!("{m} 15 09:36:50 fw ")).unwrap();
            assert!(
                h.ts.unwrap() <= Utc::now() + chrono::Duration::days(3),
                "{m}"
            );
        }
    }
}
