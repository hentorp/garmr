// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Windows event log records as JSON, from any of four shippers.
//!
//! | shipper | where the event's own data is |
//! |---|---|
//! | Winlogbeat | `winlog.event_data.*` (or `winlog.user_data.*`) — <https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-winlog> |
//! | NXLog `im_msvistalog` | flat, beside NXLog's own fields — <https://docs.nxlog.com/refman/current/im/msvistalog.html> |
//! | Fluent Bit `winevtlog` | `EventData.*`, with `event_data_as_map true` — <https://docs.fluentbit.io/manual/data-pipeline/inputs/windows-event-log-winevtlog> |
//! | Vector `windows_event_log` | `event_data.*` / `user_data.*` — <https://vector.dev/docs/reference/configuration/sources/windows_event_log/> |
//!
//! Without `event_data_as_map`, Fluent Bit sends the values as a positional
//! `StringInserts` array. Positions differ per event id and version, so they are
//! not mapped: such an event keeps its id, host and message and nothing more.
//!
//! What the values mean per event id is from Microsoft's event reference,
//! `https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-<id>`.
//! It is less uniform than it looks: in 4732 `TargetUserName` is the GROUP, in
//! 4740 `TargetDomainName` is the COMPUTER the lockout came from.
//!
//! The event's own data is also kept under its Windows names (`TargetUserName`,
//! `LogonType`, …), so community Sigma rules for `product: windows` read it as is.

use std::collections::BTreeMap;

use chrono::Utc;
use garmr_core::Event;
use serde_json::{Map, Value};

use super::{at, scalar, Fields, Parsed, MAX_VERBATIM_FIELDS};
use crate::normalize;

/// The four shapes, reduced to one.
struct Record {
    id: Option<String>,
    channel: Option<String>,
    computer: Option<String>,
    provider: Option<String>,
    time: Option<String>,
    level: Option<String>,
    message: Option<String>,
    /// Account the event was logged under, when the shipper resolves it.
    account: Option<String>,
    data: BTreeMap<String, String>,
}

/// Top-level keys that are NXLog's own, not the event's. `AccountName` is absent
/// on purpose: NXLog uses it for the logging account and service events use it for
/// the service's, and a flat record cannot tell the two apart.
const NXLOG_OWN: [&str; 28] = [
    "ActivityID",
    "Category",
    "Channel",
    "Domain",
    "EventID",
    "EventReceivedTime",
    "EventTime",
    "EventType",
    "ExecutionProcessID",
    "ExecutionThreadID",
    "Hostname",
    "Keywords",
    "Message",
    "Opcode",
    "OpcodeValue",
    "ProviderGuid",
    "ProcessID",
    "RecordNumber",
    "RelatedActivityID",
    "Severity",
    "SeverityValue",
    "SourceModuleName",
    "SourceModuleType",
    "SourceName",
    "Task",
    "ThreadID",
    "UserID",
    "Version",
];

fn record(v: &Value) -> Option<Record> {
    // The leaves of the first of these objects that is present.
    let map = |paths: &[&[&str]]| -> BTreeMap<String, String> {
        paths
            .iter()
            .find_map(|p| p.iter().try_fold(v, |cur, k| cur.get(k))?.as_object())
            .map(|m| leaves(m, |_| true))
            .unwrap_or_default()
    };
    if v.get("winlog").is_some_and(Value::is_object) {
        return Some(Record {
            id: at(v, &["winlog", "event_id"]).or_else(|| at(v, &["event", "code"])),
            channel: at(v, &["winlog", "channel"]),
            computer: at(v, &["winlog", "computer_name"]),
            provider: at(v, &["winlog", "provider_name"]),
            time: at(v, &["@timestamp"]),
            level: at(v, &["log", "level"]),
            message: at(v, &["message"]),
            account: at(v, &["winlog", "user", "name"]),
            data: map(&[&["winlog", "event_data"], &["winlog", "user_data"]]),
        });
    }
    if v.get("event_id").is_some() && v.get("channel").is_some() {
        return Some(Record {
            id: at(v, &["event_id"]),
            channel: at(v, &["channel"]),
            computer: at(v, &["computer"]).or_else(|| at(v, &["host"])),
            provider: at(v, &["provider_name"]),
            time: at(v, &["timestamp"]),
            level: at(v, &["level"]),
            message: at(v, &["message"]),
            account: None,
            data: match map(&[&["event_data"]]) {
                m if m.is_empty() => map(&[&["user_data"]]),
                m => m,
            },
        });
    }
    v.get("EventID")?;
    let fluent_bit = v.get("Computer").is_some() && v.get("Hostname").is_none();
    let data = if fluent_bit {
        map(&[&["EventData"]])
    } else {
        let own = |k: &str| !NXLOG_OWN.contains(&k);
        leaves(v.as_object()?, own)
    };
    Some(Record {
        id: at(v, &["EventID"]),
        channel: at(v, &["Channel"]),
        computer: at(v, &["Computer"]).or_else(|| at(v, &["Hostname"])),
        provider: at(v, &["ProviderName"]).or_else(|| at(v, &["SourceName"])),
        time: at(v, &["TimeCreated"]).or_else(|| at(v, &["EventTime"])),
        level: at(v, &["Severity"]),
        message: at(v, &["Message"]),
        account: None,
        data,
    })
}

/// An object's scalar leaves. NXLog's optional `EventData.` prefix is dropped, and
/// one level of nesting is looked through (user data sits inside the element named
/// after its schema, e.g. `LogFileCleared`, in shippers that keep the XML shape).
fn leaves(m: &Map<String, Value>, keep: impl Fn(&str) -> bool) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in m.iter().filter(|(k, _)| keep(k)) {
        if let Value::Object(inner) = v {
            for (k, v) in inner {
                if let Some(s) = scalar(v) {
                    out.entry(k.clone()).or_insert(s);
                }
            }
        } else if let Some(s) = scalar(v) {
            let k = k.strip_prefix("EventData.").unwrap_or(k);
            out.insert(k.to_string(), s);
        }
    }
    out
}

pub(super) fn to_event(v: &Value, env: &str) -> Event {
    let raw = || v.to_string();
    let Some(r) = record(v) else {
        // Not a Windows event in any known shape: keep it whole, claim nothing.
        return Parsed {
            service: "windows".into(),
            log_type: "system",
            ..Default::default()
        }
        .into_event("windows", env, &raw());
    };

    let mut f = Fields::default();
    f.set("event_id", r.id.as_deref());
    normalise(&r, &mut f);
    for (key, val) in [
        ("EventID", &r.id),
        ("Channel", &r.channel),
        ("Provider_Name", &r.provider),
        ("Computer", &r.computer),
    ] {
        f.set(key, val.as_deref());
    }
    for (k, val) in r.data.iter().take(MAX_VERBATIM_FIELDS) {
        f.set(k, Some(val));
    }

    let now = Utc::now();
    Parsed {
        ts: r.time.as_deref().and_then(|t| normalize::timestamp(t, now)),
        host: r.computer,
        service: service(r.channel.as_deref()),
        severity: r.level.map(|l| l.to_ascii_lowercase()),
        log_type: "system",
        message: r.message,
        fields: f,
    }
    .into_event("windows", env, &raw())
}

/// `Security` → `windows-security`; `Microsoft-Windows-PowerShell/Operational` →
/// `windows-powershell`.
fn service(channel: Option<&str>) -> String {
    let Some(c) = channel else {
        return "windows".into();
    };
    let c = c.strip_prefix("Microsoft-Windows-").unwrap_or(c);
    let c = c.split('/').next().unwrap_or(c).to_ascii_lowercase();
    format!("windows-{}", c.replace(' ', "-"))
}

fn normalise(r: &Record, f: &mut Fields) {
    let d = |k: &str| r.data.get(k).map(String::as_str);
    let provider = r.provider.as_deref().unwrap_or_default();
    let id = r.id.as_deref().unwrap_or_default();

    // Event ids are only unique within a provider: an application is free to log
    // its own 4625.
    match (provider, id) {
        ("Microsoft-Windows-Security-Auditing", _) => {}
        ("Microsoft-Windows-Eventlog", "1102") => {
            f.class("log_cleared", "clear", Some("success"));
            f.set("user", d("SubjectUserName"));
            return;
        }
        ("Service Control Manager", "7045") => {
            f.class("service_installed", "install", Some("success"));
            f.set("user", r.account.as_deref());
            f.set("target_service", d("ServiceName"));
            f.set("cmdline", d("ImagePath"));
            return;
        }
        _ => return,
    }

    let subject = |f: &mut Fields| f.set("user", d("SubjectUserName"));
    match id {
        "4624" | "4625" => {
            let ok = id == "4624";
            f.class(
                "logon",
                "logon",
                Some(if ok { "success" } else { "failure" }),
            );
            f.set("user", d("TargetUserName"));
            f.ip("src_ip", d("IpAddress"));
            f.set("src_host", d("WorkstationName"));
        }
        // On a domain controller a wrong password is one of these two, not 4625.
        "4771" => {
            f.class("kerberos_preauth", "logon", Some("failure"));
            f.set("user", d("TargetUserName"));
            f.ip("src_ip", d("IpAddress"));
        }
        "4776" => {
            let outcome = d("Status").map(|s| match s {
                "0x0" => "success",
                _ => "failure",
            });
            f.class("credential_validation", "logon", outcome);
            f.set("user", d("TargetUserName"));
            f.set("src_host", d("Workstation"));
        }
        "4720" => {
            f.class("user_created", "create", Some("success"));
            subject(f);
            f.set("target_user", d("TargetUserName"));
            f.set("account_scope", account_scope(r));
        }
        // Member added to a global / local / universal security group.
        "4728" | "4732" | "4756" => {
            f.class("group_member_added", "add", Some("success"));
            subject(f);
            f.set("target_group", d("TargetUserName"));
            // For a local group the name is often "-", leaving only the SID.
            f.set("target_user", d("MemberName"));
            f.set("target_user", d("MemberSid"));
        }
        "4740" => {
            f.class("account_lockout", "lockout", None);
            f.set("user", d("TargetUserName"));
            f.set("src_host", d("TargetDomainName"));
        }
        "4698" => {
            f.class("scheduled_task_created", "create", Some("success"));
            subject(f);
            f.set("target_task", d("TaskName"));
            f.set("cmdline", d("TaskContent").and_then(task_command));
        }
        "4697" => {
            f.class("service_installed", "install", Some("success"));
            subject(f);
            f.set("target_service", d("ServiceName"));
            f.set("cmdline", d("ServiceFileName"));
        }
        _ => {}
    }
}

/// Whether 4720 created a local or a domain account. For a local account Windows
/// writes the computer's own name as the domain.
fn account_scope(r: &Record) -> Option<&'static str> {
    let domain = r.data.get("TargetDomainName")?;
    let computer = r.computer.as_deref()?.split('.').next()?;
    Some(if domain.eq_ignore_ascii_case(computer) {
        "local"
    } else {
        "domain"
    })
}

/// What a scheduled task runs: every `<Command>` of the task XML with its
/// `<Arguments>`. Read on its own so a rule on the command cannot be satisfied —
/// or evaded — by text in the task's description.
fn task_command(xml: &str) -> Option<String> {
    let mut out = Vec::new();
    for exec in xml.split("<Exec>").skip(1) {
        let exec = exec.split("</Exec>").next().unwrap_or(exec);
        let tag = |name: &str| {
            let (_, rest) = exec.split_once(&format!("<{name}>"))?;
            Some(unescape_xml(rest.split_once("</")?.0.trim()))
        };
        out.extend(tag("Command").map(|c| match tag("Arguments") {
            Some(args) => format!("{c} {args}"),
            None => c,
        }));
    }
    (!out.is_empty()).then(|| out.join(" ; "))
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}
