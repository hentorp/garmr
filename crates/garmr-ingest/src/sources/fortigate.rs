// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! FortiGate (FortiOS) syslog in its default `key=value` format.
//!
//! Field meanings and the log ids below are from Fortinet's log reference:
//! <https://docs.fortinet.com/document/fortigate/7.6.6/fortios-log-message-reference/32002>
//! (admin login failed; `/32001`, `/44547` and the neighbouring pages for the
//! rest). `logid` is ten digits — type, subtype, then a six-digit message id —
//! and the message id is what the reference indexes, so that is `event_id`.
//!
//! The same device set to `format cef` is handled by [`super::cef`], which fills
//! the same fields through [`classify`].

use super::{header, Fields, Pairs, Parsed};
use crate::normalize;

/// Keys that can begin a FortiOS record; what precedes one must be a header.
const LEADING: [&str; 8] = [
    "date",
    "time",
    "devname",
    "devid",
    "logver",
    "timestamp",
    "eventtime",
    "logid",
];

/// Values worth having as fields beside the normalised ones. The full record is
/// in `message`; this is a list, not everything, because a busy FortiGate logs
/// sixty keys per session and each stored key costs index space.
const VERBATIM: [&str; 20] = [
    "logid",
    "type",
    "subtype",
    "level",
    "vd",
    "logdesc",
    "ui",
    "method",
    "cfgpath",
    "cfgobj",
    "cfgattr",
    "attack",
    "attackid",
    "policyid",
    "srcintf",
    "dstintf",
    "srccountry",
    "dstcountry",
    "tunneltype",
    "reason",
];

pub(super) fn parse(line: &str) -> Option<Parsed> {
    // Cheap reject before any parsing: this runs on every syslog line.
    if !line.contains("logid=") || !(line.contains("devname=") || line.contains("devid=")) {
        return None;
    }
    let eq = line.find('=')?;
    let start = line[..eq].rfind([' ', '>']).map_or(0, |i| i + 1);
    if !LEADING.contains(&&line[start..eq]) {
        return None;
    }
    let header = header::parse(&line[..start])?;
    let kv = pairs(&line[start..]);
    let get = |k: &str| kv.get(k);
    let logid = get("logid").filter(|l| l.len() == 10 && l.bytes().all(|b| b.is_ascii_digit()))?;
    get("type")?;

    let mut fields = Fields::default();
    classify(&logid[4..], &get, &mut fields);

    Some(Parsed {
        ts: time(&get).or(header.ts),
        host: get("devname")
            .or_else(|| get("devid"))
            .map(str::to_string)
            .or(header.host),
        service: "fortigate".into(),
        // For UTM events `severity` rates the threat and `level` only the log
        // line; where both exist the threat's is the one an analyst means.
        severity: get("severity")
            .or_else(|| get("level"))
            .map(str::to_ascii_lowercase),
        log_type: "firewall",
        message: Some(line.trim().to_string()),
        fields,
    })
}

/// `eventtime` is the exact instant (nanoseconds since 6.2, seconds before). The
/// printed date/time needs `tz` to mean anything.
fn time<'a>(get: &impl Fn(&str) -> Option<&'a str>) -> Option<chrono::DateTime<chrono::Utc>> {
    let now = chrono::Utc::now();
    if let Some(t) = get("eventtime").and_then(|t| normalize::epoch(t.parse().ok()?)) {
        return Some(t);
    }
    let (date, clock) = (get("date")?, get("time")?);
    normalize::timestamp(
        &format!("{date} {clock} {}", get("tz").unwrap_or_default()),
        now,
    )
}

/// Fill the normalised fields from FortiOS keys.
pub(super) fn classify<'a>(
    message_id: &str,
    get: &impl Fn(&str) -> Option<&'a str>,
    f: &mut Fields,
) {
    let id = message_id.trim_start_matches('0');
    f.set("event_id", Some(id));
    for k in VERBATIM {
        f.set(k, get(k));
    }
    let action = get("action").map(str::to_ascii_lowercase);
    let action = action.as_deref();
    let status = match get("status").map(str::to_ascii_lowercase).as_deref() {
        Some("success") => Some("success"),
        Some("failed" | "failure") => Some("failure"),
        _ => None,
    };
    match id {
        "32001" => f.class("admin_login", "login", Some("success")),
        "32002" => f.class("admin_login", "login", Some("failure")),
        // Object/attribute configured through the GUI, CLI or API.
        "44545" | "44546" | "44547" | "44549" => f.class(
            "config_change",
            action.unwrap_or("configure"),
            Some("success"),
        ),
        "39426" => f.class("vpn_login", "ssl-login-fail", Some("failure")),
        "39947" => f.class("vpn_login", "tunnel-up", Some("success")),
        _ if get("subtype") == Some("ips") => f.set("event_type", Some("ips")),
        _ if get("type") == Some("traffic") => f.set("event_type", Some("traffic")),
        _ => {}
    }
    f.set("action", action);
    f.set("outcome", status.or_else(|| verdict(action?)));

    f.set("user", get("user"));
    // VPN events name the peer `remip`; admin events predating `srcip` only have
    // it inside `ui`, as `https(10.0.0.9)`.
    for v in [
        get("srcip"),
        get("remip"),
        get("ui").and_then(|u| u.split_once('(')?.1.strip_suffix(')')),
    ] {
        f.ip("src_ip", v);
    }
    f.ip("dst_ip", get("dstip"));
    f.port(get("dstport"));
}

/// What the firewall did with a session or a detection. Actions whose effect is
/// not stated by the word itself are left without an outcome.
pub(super) fn verdict(action: &str) -> Option<&'static str> {
    match action {
        "deny" | "denied" | "drop" | "dropped" | "block" | "blocked" | "reset" | "reset_client"
        | "reset_server" | "drop_session" | "clear_session" | "drop-all-packets"
        | "reset-client" | "reset-server" | "reset-both" | "block-url" | "block-ip"
        | "sinkhole" | "random-drop" => Some("denied"),
        "accept" | "allow" | "alert" | "detected" | "pass" | "passthrough" | "pass_session" => {
            Some("success")
        }
        _ => None,
    }
}

/// Split `k=v k="v v"`.
fn pairs(s: &str) -> Pairs {
    let mut out = Pairs::default();
    let mut rest = s.trim_start();
    while let Some((key, tail)) = rest.split_once('=') {
        // Junk between pairs: keep only the word touching the `=`.
        let key = key.rsplit(char::is_whitespace).next().unwrap_or(key);
        let (val, after) = match tail.strip_prefix('"') {
            Some(q) => quoted(q),
            None => {
                let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
                (tail[..end].to_string(), &tail[end..])
            }
        };
        if !key.is_empty() {
            out.add(key, val);
        }
        rest = after.trim_start();
    }
    out
}

/// Read up to the closing quote, honouring `\"`. Returns the value and the rest.
fn quoted(s: &str) -> (String, &str) {
    let mut val = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return (val, &s[i + 1..]),
            '\\' => match chars.next() {
                Some((_, e @ ('"' | '\\'))) => val.push(e),
                Some((_, e)) => val.extend(['\\', e]),
                None => val.push('\\'),
            },
            c => val.push(c),
        }
    }
    (val, "")
}
