// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Product-specific adapters: Windows events, Microsoft 365, Entra ID, FortiGate,
//! Cisco ASA and CEF.
//!
//! They share one output vocabulary, so a rule is written once and holds for
//! every vendor:
//!
//! | field | meaning |
//! |---|---|
//! | `user` | the account that acted, or tried to |
//! | `target_user` / `target_group` | the account / group it was done to |
//! | `src_ip`, `dst_ip`, `port` | peer, destination, destination port |
//! | `action` | the product's own verb |
//! | `outcome` | `success`, `failure` or `denied` |
//! | `event_type` | garmr's class for it: `logon`, `admin_login`, `vpn_login`, `config_change`, `ips`, … |
//! | `event_id` | the product's own event number |
//!
//! **Never guess.** Every shape below was checked against the vendor's published
//! format, linked where it is parsed. A field that cannot be read stays empty,
//! and a record that is not understood at all is still stored with its raw text
//! as the message — searchable, and visibly unparsed.

mod asa;
mod cef;
mod entra;
mod fortigate;
mod header;
mod m365;
mod windows;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use garmr_core::Event;
use serde_json::Value;

use crate::{normalize, syslog, JsonAdapter, LineAdapter};

/// Largest value kept for a field copied verbatim from a source record. Enough
/// for a scheduled task's XML or a mailbox rule's parameters; the full text of
/// most sources is in `message` anyway.
const MAX_VERBATIM: usize = 8 * 1024;
/// Most fields copied verbatim from one record, so a hostile or runaway producer
/// cannot turn one event into thousands of index terms.
const MAX_VERBATIM_FIELDS: usize = 64;

/// Adapters whose body is JSON records.
pub(crate) fn json_adapters() -> Vec<JsonAdapter> {
    vec![
        JsonAdapter {
            name: "windows",
            version: "1.0",
            map: windows::to_event,
        },
        JsonAdapter {
            name: "m365",
            version: "1.0",
            map: m365::to_event,
        },
        JsonAdapter {
            name: "entra",
            version: "1.0",
            map: entra::to_event,
        },
    ]
}

/// Adapters whose body is text lines.
pub(crate) fn line_adapters() -> Vec<LineAdapter> {
    vec![
        // `syslog` recognises the vendor payloads below by itself, so a relay
        // carrying several device types needs only this one.
        LineAdapter {
            name: "syslog",
            version: "1.0",
            map: syslog::parse_line,
        },
        LineAdapter {
            name: "fortigate",
            version: "1.0",
            map: |line, env| labelled("fortigate", line, env),
        },
        LineAdapter {
            name: "cisco-asa",
            version: "1.0",
            map: |line, env| labelled("cisco-asa", line, env),
        },
        LineAdapter {
            name: "cef",
            version: "1.0",
            map: |line, env| labelled("cef", line, env),
        },
    ]
}

/// A line sent to a vendor's own adapter: parsed like any syslog line, but the
/// event's `source` is the format the sender named — so a collector token bound
/// to `fortigate` can send FortiGate logs and nothing else.
fn labelled(source: &'static str, line: &str, env: &str) -> Event {
    Event {
        source: source.into(),
        ..syslog::parse_line(line, env)
    }
}

/// Recognise a vendor payload inside a syslog line, or `None`.
///
/// Recognition is positional: the marker must START the payload, with nothing
/// but a syslog header in front. Text further in is attacker-reachable — an SSH
/// username may be `%ASA-6-605005: …` — and matching it there would let a login
/// prompt forge a firewall's log.
pub(crate) fn recognise(line: &str, env: &str) -> Option<Event> {
    let parsed = asa::parse(line)
        .or_else(|| cef::parse(line))
        .or_else(|| fortigate::parse(line))?;
    Some(parsed.into_event("syslog", env, line))
}

/// What an adapter read from one record. Labels it did not find stay `None`.
#[derive(Default)]
struct Parsed {
    ts: Option<DateTime<Utc>>,
    host: Option<String>,
    service: String,
    severity: Option<String>,
    log_type: &'static str,
    message: Option<String>,
    fields: Fields,
}

impl Parsed {
    /// `raw` is the message when the record had no readable one of its own.
    fn into_event(self, source: &str, env: &str, raw: &str) -> Event {
        Event {
            ts: self.ts.unwrap_or_else(Utc::now),
            host: self.host.unwrap_or_else(|| "unknown".into()).into(),
            service: self.service.into(),
            source: source.into(),
            environment: env.into(),
            severity: self.severity.unwrap_or_else(|| "info".into()).into(),
            log_type: self.log_type.into(),
            message: self.message.unwrap_or_else(|| raw.to_string()),
            fields: self.fields.0,
        }
    }
}

/// The field map under construction. Every setter drops a value that means
/// "nothing" in some product (`-`, `N/A`, …), and the first value set wins.
#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Fields {
    fn set(&mut self, key: &str, val: Option<impl AsRef<str>>) {
        let Some(val) = val else { return };
        let val = val.as_ref().trim();
        if !is_placeholder(val) {
            self.0
                .entry(key.to_string())
                .or_insert_with(|| normalize::clamp(val, MAX_VERBATIM).to_string());
        }
    }

    /// Set an address field — only if the value is an address.
    fn ip(&mut self, key: &str, val: Option<impl AsRef<str>>) {
        self.set(key, val.and_then(|v| normalize::ip(v.as_ref())));
    }

    /// Set the destination `port` — only if the value is a port.
    fn port(&mut self, val: Option<impl AsRef<str>>) {
        self.set("port", val.and_then(|v| normalize::port(v.as_ref())));
    }

    /// Set `event_type`, `action` and `outcome` together.
    fn class(&mut self, event_type: &str, action: &str, outcome: Option<&str>) {
        self.set("event_type", Some(event_type));
        self.set("action", Some(action));
        self.set("outcome", outcome);
    }
}

/// The `key=value` pairs of one record.
///
/// A key given twice with different values reads as absent. No supported device
/// repeats a key, so a repeat means one of the two came out of a free-form value
/// — typically a username typed at a login prompt by whoever wants the log to
/// name another address — and there is no telling which.
#[derive(Default)]
struct Pairs(BTreeMap<String, Option<String>>);

impl Pairs {
    fn add(&mut self, key: &str, val: String) {
        self.0
            .entry(key.to_string())
            .and_modify(|v| {
                if v.as_ref() != Some(&val) {
                    *v = None;
                }
            })
            .or_insert(Some(val));
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.as_deref()
    }
}

/// The spellings of "no value" the supported products use. `*****` is how an ASA
/// writes a user name it does not know; taken literally it would be one very busy
/// account.
fn is_placeholder(v: &str) -> bool {
    v.bytes().all(|b| b == b'*')
        || v == "-"
        || v == "?"
        || v.eq_ignore_ascii_case("n/a")
        || v == "(null)"
}

/// A JSON scalar as text; objects, arrays and null have none.
pub(crate) fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The scalar at a path of keys.
fn at(v: &Value, path: &[&str]) -> Option<String> {
    path.iter()
        .try_fold(v, |cur, k| cur.get(k))
        .and_then(scalar)
        .filter(|s| !is_placeholder(s.trim()))
}

/// Copy an object's leaves into `out` as `prefix.key` / `prefix.key.key`; an
/// array is kept whole as its JSON text. Bounded in count, size and depth.
pub(crate) fn flatten(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    fn walk(
        path: &str,
        v: &Value,
        depth: u8,
        left: &mut usize,
        out: &mut BTreeMap<String, String>,
    ) {
        if *left == 0 {
            return;
        }
        let text = match v {
            Value::Object(m) if depth < 4 => {
                for (k, inner) in m {
                    walk(&format!("{path}.{k}"), inner, depth + 1, left, out);
                }
                return;
            }
            Value::Null => return,
            Value::Object(_) | Value::Array(_) => v.to_string(),
            leaf => scalar(leaf).unwrap_or_default(),
        };
        if !text.is_empty() {
            *left -= 1;
            out.insert(
                path.to_string(),
                normalize::clamp(&text, MAX_VERBATIM).to_string(),
            );
        }
    }
    walk(prefix, v, 0, &mut MAX_VERBATIM_FIELDS.clone(), out);
}

#[cfg(test)]
mod tests;
