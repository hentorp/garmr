// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Small value normalisers shared by every ingest path.
//!
//! One rule governs all of them: **never guess**. A value that cannot be read
//! for certain yields `None` and the field stays empty — an absent address costs
//! a rule one match, a wrong address sends an analyst after the wrong machine.

use std::net::IpAddr;

use chrono::{DateTime, Duration, Local, NaiveDateTime, TimeZone, Utc};

/// The canonical `service` for a daemon that logs under several names.
///
/// Every SSH rule and correlation keys on `service = 'sshd'`, but the same
/// daemon arrives under at least five names depending on distribution, OpenSSH
/// version and collector: Debian/Ubuntu call the unit `ssh.service`, OpenSSH 9.8
/// moved per-connection logging into `sshd-session` and OpenSSH 10 split
/// authentication into `sshd-auth`, and socket activation yields
/// `ssh@<n>-<peer>.service`. Rules that list today's names go blind on the next
/// split, so the names are folded here instead — for every collector at once.
pub fn service(name: &str) -> &str {
    let base = name.strip_suffix(".service").unwrap_or(name);
    let base = base.split_once('@').map_or(base, |(unit, _)| unit);
    match base {
        "ssh" | "sshd" | "sshd-session" | "sshd-auth" => "sshd",
        _ => name,
    }
}

/// A clean IP address, or nothing.
///
/// Accepts the decorations real products add — a port (`10.0.0.1:443`,
/// `[2001:db8::1]:443`), the IPv4-mapped form Windows logs (`::ffff:10.0.0.1`)
/// — and refuses everything that is not an address, including the unspecified
/// address products use as "none" (`0.0.0.0`, `::`).
pub fn ip(raw: &str) -> Option<String> {
    let s = raw.trim();
    let bare = if let Some(rest) = s.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if s.matches(':').count() == 1 {
        // Exactly one colon is IPv4:port; an IPv6 address always has two or more.
        s.split_once(':')?.0
    } else {
        s
    };
    let addr = match bare.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    (!addr.is_unspecified()).then(|| addr.to_string())
}

/// A TCP/UDP port that is actually a port. `0` is how products spell "none".
pub fn port(raw: &str) -> Option<String> {
    raw.trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .map(|p| p.to_string())
}

/// A Unix epoch in seconds, milliseconds, microseconds or nanoseconds, told
/// apart by magnitude. The bands do not overlap for any date between 2001 and
/// 2286, so this is a reading, not a guess; anything outside them is refused.
pub fn epoch(n: i64) -> Option<DateTime<Utc>> {
    match n {
        1_000_000_000..=9_999_999_999 => DateTime::from_timestamp(n, 0),
        1_000_000_000_000..=9_999_999_999_999 => DateTime::from_timestamp_millis(n),
        1_000_000_000_000_000..=9_999_999_999_999_999 => DateTime::from_timestamp_micros(n),
        1_000_000_000_000_000_000..=i64::MAX => Some(DateTime::from_timestamp_nanos(n)),
        _ => None,
    }
}

/// Place a timestamp that carries NO zone on the UTC timeline.
///
/// Firewalls and agents routinely log wall-clock time without saying whose wall.
/// Reading it as this server's local time is right only when the two agree; when
/// they do not, the event lands whole hours away and silently falls outside
/// every correlation window. A zone mistake is always under ~14 h, so:
///
/// * within a few minutes of now → the zones agree, keep the logged time;
/// * off by less than that → a zone mismatch or a delayed batch, use receive time;
/// * further away → a historical import, where receive time would be absurd.
pub fn zoneless(naive: NaiveDateTime, now: DateTime<Utc>) -> DateTime<Utc> {
    let Some(read) = Local.from_local_datetime(&naive).earliest() else {
        return now; // inside a DST gap: no such local time exists
    };
    let read = read.with_timezone(&Utc);
    let off = (now - read).abs();
    if off <= Duration::minutes(10) || off > Duration::hours(15) {
        read
    } else {
        now
    }
}

/// Parse the timestamp spellings the supported sources emit. A value without a
/// zone goes through [`zoneless`]; an unreadable one is `None`.
pub fn timestamp(raw: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<i64>() {
        return epoch(n);
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    for f in [
        "%Y-%m-%d %H:%M:%S%.f %z",
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
    ] {
        if let Ok(t) = DateTime::parse_from_str(s, f) {
            return Some(t.with_timezone(&Utc));
        }
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(s, f).ok())
        .map(|n| zoneless(n, now))
}

/// `s` cut to at most `max` bytes, on a character boundary.
pub fn clamp(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_openssh_logs_under_is_sshd() {
        // Guards: 17 of 20 linux-auth rules and both SSH correlations key on
        // `sshd` and never fired on Debian/Ubuntu or OpenSSH >= 9.8.
        for name in [
            "sshd",
            "ssh",
            "ssh.service",
            "sshd.service",
            "sshd-session",
            "sshd-auth",
            "sshd@3-10.0.0.1:22-10.0.0.9:51022.service",
        ] {
            assert_eq!(service(name), "sshd", "{name}");
        }
        // Neighbours that are NOT the SSH daemon keep their own name.
        for name in ["ssh-agent", "sshguard", "sudo", "getty@tty1.service", ""] {
            assert_eq!(service(name), name);
        }
    }

    #[test]
    fn an_address_is_read_through_its_decorations_or_not_at_all() {
        for (raw, want) in [
            ("203.0.113.7", Some("203.0.113.7")),
            ("203.0.113.7:51022", Some("203.0.113.7")),
            ("::ffff:10.0.0.12", Some("10.0.0.12")),
            ("[2001:db8::1]:443", Some("2001:db8::1")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("-", None),
            ("N/A", None),
            ("0.0.0.0", None),
            ("outside", None),
            ("999.1.1.1", None),
            ("", None),
        ] {
            assert_eq!(ip(raw).as_deref(), want, "{raw:?}");
        }
    }

    #[test]
    fn epochs_are_told_apart_by_magnitude() {
        let want = 1_700_000_000;
        for n in [
            1_700_000_000,
            1_700_000_000_000,
            1_700_000_000_000_000,
            1_700_000_000_000_000_000,
        ] {
            assert_eq!(epoch(n).unwrap().timestamp(), want, "{n}");
        }
        assert!(epoch(42).is_none(), "a small integer is not a timestamp");
    }

    #[test]
    fn a_zoneless_time_never_lands_hours_away_from_a_live_event() {
        // Guards: a firewall on UTC and a server on CET put every event an hour
        // outside a 30-minute correlation window, so the burst rule stayed quiet.
        let now = Utc::now();
        let local = now.with_timezone(&Local).naive_local();
        assert_eq!(zoneless(local - Duration::hours(2), now), now);
        let near = zoneless(local - Duration::minutes(1), now);
        assert_eq!(now - near, Duration::minutes(1), "agreeing clocks are kept");
        let old = zoneless(local - Duration::days(30), now);
        assert!(
            now - old > Duration::days(29),
            "an import keeps its history"
        );
    }

    #[test]
    fn clamping_never_splits_a_character() {
        assert_eq!(clamp("åäö", 3), "å");
        assert_eq!(clamp("abc", 10), "abc");
    }
}
