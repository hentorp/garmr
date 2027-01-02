// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! ArcSight Common Event Format, the lingua franca of security appliances:
//! `CEF:0|Vendor|Product|Version|Class ID|Name|Severity|key=value …`.
//!
//! Header order, escaping (`\|`, `\\`, `\=`, `\n`) and the 0–10 severity bands
//! follow the published "Common Event Format" v25 document. Two vendors need more
//! than the standard keys:
//!
//! * **Palo Alto Networks** — PAN-OS 10.0 CEF Configuration Guide
//!   (<https://docs.paloaltonetworks.com/resources/cef>). The log type is in the
//!   header's Name field, severity is PAN's own 1–5 inside CEF's 0–10 slot, and
//!   the GlobalProtect format has no severity field at all. The guide configures
//!   every field by hand on the firewall, so what arrives is only as complete as
//!   the format string the administrator pasted.
//! * **Fortinet** — "FortiOS to CEF log field mapping guidelines" in the FortiOS
//!   log reference; FortiOS keys come back as `FTNTFGT<key>`.
//!
//! PAN-OS writes an administrator's login as free text inside a System log's
//! `msg`. That text is not parsed: it has no published grammar, and its address
//! would be a guess.

use std::sync::LazyLock;

use regex::Regex;

use super::{fortigate, header, Fields, Pairs, Parsed};
use crate::normalize;

pub(super) fn parse(line: &str) -> Option<Parsed> {
    let at = line.find("CEF:")?;
    let head = header::parse(&line[..at])?;
    // FortiOS prints a space after the colon.
    let mut rest = line[at + 4..].trim_start();
    let mut part = || {
        let (v, tail) = header_field(rest)?;
        rest = tail;
        Some(v)
    };
    let version = part()?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (vendor, product, _product_version) = (part()?, part()?, part()?);
    let (class, name) = (part()?, part()?);
    // GlobalProtect's format string omits severity; the extension follows at once.
    let severity = header_field(rest)
        .filter(|(v, _)| !v.contains('='))
        .map(|(v, tail)| {
            rest = tail;
            v
        });
    let ext = extension(rest);
    let get = |k: &str| ext.get(k);

    let mut f = Fields::default();
    // Asset inventory reads `firewall` as "this host is a router", so it is only
    // claimed for products known to be one.
    let mut log_type = "firewall";
    let (service, level) = match (vendor.as_str(), product.as_str()) {
        ("Palo Alto Networks", "PAN-OS") => {
            pan_os(&class, &name, &get, &mut f);
            let level = severity.as_deref().and_then(|s| match s {
                "1" => Some("informational"),
                "2" => Some("low"),
                "3" => Some("medium"),
                "4" => Some("high"),
                "5" => Some("critical"),
                _ => None,
            });
            ("pan-os".to_string(), level.map(str::to_string))
        }
        (v, p) if v == "Fortinet" && p.eq_ignore_ascii_case("fortigate") => {
            fortinet(&class, &get, &mut f);
            let level = get("FTNTFGTseverity").or_else(|| get("FTNTFGTlevel"));
            ("fortigate".to_string(), level.map(str::to_ascii_lowercase))
        }
        _ => {
            log_type = "security_alert";
            (slug(&product), severity.as_deref().and_then(band))
        }
    };

    // The standard keys, for every vendor; fields already set are kept.
    f.set("event_id", Some(&class));
    f.set("event_name", Some(&name));
    f.ip("src_ip", get("src"));
    f.ip("dst_ip", get("dst"));
    f.port(get("dpt"));
    f.set("user", get("suser").or_else(|| get("duser")));
    if get("suser").is_some() {
        f.set("target_user", get("duser"));
    }
    f.set("action", get("act"));
    f.set(
        "outcome",
        get("outcome").and_then(|o| match o.to_ascii_lowercase().as_str() {
            "success" | "succeeded" => Some("success"),
            "failure" | "failed" => Some("failure"),
            _ => None,
        }),
    );
    for k in [
        "cat",
        "reason",
        "request",
        "app",
        "fname",
        "deviceExternalId",
    ] {
        f.set(k, get(k));
    }

    Some(Parsed {
        ts: get("rt").and_then(time).or(head.ts),
        host: get("dvchost")
            .or_else(|| get("dvc"))
            .filter(|h| !h.is_empty())
            .map(str::to_string)
            .or(head.host),
        service,
        severity: level,
        log_type,
        message: Some(line.trim().to_string()),
        fields: f,
    })
}

fn pan_os<'a>(class: &str, name: &str, get: &impl Fn(&str) -> Option<&'a str>, f: &mut Fields) {
    match name.to_ascii_uppercase().as_str() {
        "CONFIG" => {
            // `class` is the result; `shost` the administrator's client.
            let outcome = match class {
                "Succeeded" => Some("success"),
                "Failed" => Some("failure"),
                "Unauthorized" => Some("denied"),
                _ => None,
            };
            f.class("config_change", get("act").unwrap_or("configure"), outcome);
            f.ip("src_ip", get("shost"));
            f.set("cfgpath", get("msg"));
        }
        "THREAT" => {
            f.set("attack", Some(class));
            if matches!(
                get("cat"),
                Some("vulnerability" | "spyware" | "virus" | "ml-virus" | "wildfire-virus")
            ) {
                f.set("event_type", Some("ips"));
            }
            f.set("outcome", get("act").and_then(fortigate::verdict));
        }
        "TRAFFIC" => {
            f.set("event_type", Some("traffic"));
            f.set("outcome", get("act").and_then(fortigate::verdict));
        }
        _ => {}
    }
    // GlobalProtect puts the TYPE where the others have the class.
    if class.eq_ignore_ascii_case("GLOBALPROTECT") {
        let status = match get("PanOSEventStatus") {
            Some("success") => Some("success"),
            Some("failure") => Some("failure"),
            _ => None,
        };
        // Stages before and after `login` also report a status; counting those
        // would turn one failed connection into several failed logins.
        if get("PanOSStage") == Some("login") {
            f.class("vpn_login", "login", status);
        }
        f.set("user", get("PanOSSourceUserName"));
        f.ip("src_ip", get("PanOSPublicIPv4"));
        f.ip("src_ip", get("PanOSPublicIPv6"));
        f.set("event_id", get("PanOSEventID"));
    }
}

fn fortinet<'a>(class: &str, get: &impl Fn(&str) -> Option<&'a str>, f: &mut Fields) {
    let cat = |i: usize| get("cat").and_then(|c| c.split(':').nth(i));
    let native = |k: &str| match k {
        "action" => get("act"),
        "status" => get("outcome"),
        "ui" => get("sproc"),
        "reason" => get("reason"),
        "user" => get("duser").or_else(|| get("suser")),
        "srcip" => get("src"),
        "dstip" => get("dst"),
        "dstport" => get("dpt"),
        "type" => cat(0),
        "subtype" => cat(1),
        other => get(&format!("FTNTFGT{other}")),
    };
    fortigate::classify(class, &native, f);
}

/// One `|`-terminated header field, unescaped, and what follows it.
fn header_field(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '|' => return Some((out.trim().to_string(), &s[i + 1..])),
            '\\' => out.push(chars.next()?.1),
            c => out.push(c),
        }
    }
    None
}

/// The extension: values may contain spaces, so a value runs until the next
/// ` key=`. An escaped `\=` never looks like one, since `\` is not a key character.
fn extension(s: &str) -> Pairs {
    static KEY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:^|\s)([A-Za-z0-9_.\[\]-]+)=").expect("static pattern"));
    let mut out = Pairs::default();
    let mut keys = KEY.captures_iter(s).peekable();
    while let Some(c) = keys.next() {
        let from = c.get(0).map_or(0, |m| m.end());
        let to = keys
            .peek()
            .and_then(|n| n.get(0))
            .map_or(s.len(), |m| m.start());
        out.add(&c[1], unescape(s[from..to.max(from)].trim_end()));
    }
    out
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (c, chars.clone().next()) {
            ('\\', Some('n' | 'r')) => out.push('\n'),
            ('\\', Some(e @ ('\\' | '=' | '|'))) => out.push(e),
            _ => {
                out.push(c);
                continue;
            }
        }
        chars.next();
    }
    out
}

/// CEF's severity bands (0–3 Low, 4–6 Medium, 7–8 High, 9–10 Very-High) and the
/// string spellings the specification also allows.
fn band(s: &str) -> Option<String> {
    let v = match s.parse::<u8>() {
        Ok(0..=3) => "low",
        Ok(4..=6) => "medium",
        Ok(7..=8) => "high",
        Ok(9..=10) => "critical",
        _ => match s.to_ascii_lowercase().as_str() {
            "low" => "low",
            "medium" => "medium",
            "high" => "high",
            "very-high" => "critical",
            _ => return None,
        },
    };
    Some(v.to_string())
}

fn time(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let now = chrono::Utc::now();
    normalize::timestamp(s, now).or_else(|| {
        let tokens: Vec<&str> = s.split_whitespace().collect();
        header::stamp(&tokens, now).map(|(t, _)| t)
    })
}

/// A product name as a service label: lower case, words joined by `-`.
fn slug(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}
