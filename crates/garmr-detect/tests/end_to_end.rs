// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Raw log record → the decoder the HTTP endpoint calls → the real rule engine.
//!
//! `packs.rs` builds its events by hand, which proves a rule matches the event
//! its author imagined. Most of the rules that never fired in production matched
//! that event perfectly: sshd was logged as service `ssh`, pgAudit rows arrived
//! without their `AUDIT:` prefix, the source IP was never extracted. So here
//! nothing is built by hand. A case in `fixtures/detections/*.toml` is the record
//! as its producer writes it, and it names EXACTLY the rules that must fire —
//! an empty list is a negative case.
//!
//! Where several collectors deliver the same record, a case is written once and
//! run in each of their shapes ([`Record::bodies`]): a rule that only works with
//! one of them is half a rule.
//!
//! The coverage tests fail when a shipped rule has no case that fires it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chrono::{Duration, TimeZone, Utc};
use garmr_core::{Config, Event};
use garmr_correlate::CorrelationEngine;
use garmr_detect::Detector;
use garmr_ingest::native::decode_with_format;
use garmr_store::Store;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Corpus {
    case: Vec<Case>,
    correlation: Vec<Scenario>,
}

/// One record, and the Sigma rules it must fire: these and no others.
#[derive(Deserialize)]
struct Case {
    name: String,
    fires: BTreeSet<String>,
    /// Labels or fields the decoder must have produced. `""` asserts absence.
    #[serde(default)]
    expect: BTreeMap<String, String>,
    #[serde(flatten)]
    record: Record,
}

/// A sequence of records, one second apart, and the correlations it must fire.
#[derive(Deserialize)]
struct Scenario {
    name: String,
    fires: BTreeSet<String>,
    /// UTC hour the sequence starts.
    #[serde(default = "noon")]
    hour: u32,
    lines: Vec<Line>,
}

fn noon() -> u32 {
    12
}

#[derive(Deserialize)]
struct Line {
    /// Send the record this many times, with `{n}` replaced by 1, 2, 3, …
    #[serde(default = "once")]
    repeat: usize,
    #[serde(flatten)]
    record: Record,
}

fn once() -> usize {
    1
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "lowercase")]
enum Record {
    /// Any record, verbatim, for the named `?format=`.
    Raw { format: String, text: String },
    /// A line a Linux program logs.
    Linux { program: String, message: String },
    /// A process start, as kunai reports it.
    Kunai { exe: String, cmdline: String },
    /// A statement in a PostgreSQL server log with pgAudit on.
    Pgaudit {
        class: String,
        command: String,
        statement: String,
    },
    /// A Windows event, with its data under Microsoft's names.
    Windows {
        id: u32,
        #[serde(default = "security_channel")]
        channel: String,
        #[serde(default = "security_provider")]
        provider: String,
        data: BTreeMap<String, String>,
    },
}

fn security_channel() -> String {
    "Security".into()
}
fn security_provider() -> String {
    "Microsoft-Windows-Security-Auditing".into()
}

impl Record {
    /// The record as each supported collector delivers it: `(label, format, body)`.
    fn bodies(&self, n: usize) -> Vec<(&'static str, Option<String>, String)> {
        let num = |s: &str| s.replace("{n}", &n.to_string());
        let native = |service: &str, log_type: &str, message: &str| {
            json!([{"host": "web01", "service": service, "source": "test", "environment": "prod",
                    "severity": "info", "log_type": log_type, "message": message,
                    "ts": "2026-01-02T10:00:00+00:00"}])
            .to_string()
        };
        match self {
            Record::Raw { format, text } => {
                // `native` is the canonical body, which has no format name.
                let format = (format != "native").then(|| format.clone());
                vec![("raw", format, num(text))]
            }
            Record::Linux { program, message } => {
                let m = num(message);
                vec![
                    (
                        "syslog listener, RFC 3164",
                        Some("syslog".into()),
                        format!("<86>Jan  2 10:00:00 web01 {program}[1234]: {m}"),
                    ),
                    (
                        "syslog listener, RFC 5424",
                        Some("syslog".into()),
                        format!("<86>1 2026-01-02T10:00:00Z web01 {program} 1234 - - {m}"),
                    ),
                    ("Vector journald", None, native(program, "system", &m)),
                ]
            }
            Record::Kunai { exe, cmdline } => {
                let line = json!({
                    "data": {"ancestors": "/usr/lib/systemd/systemd", "command_line": num(cmdline),
                             "exe": {"path": exe}},
                    "info": {"host": {"name": "web01"}, "event": {"source": "kunai", "id": 1, "name": "execve"},
                             "task": {"name": "x", "pid": 4242, "user": "root"},
                             "utc_time": "2026-01-02T10:00:00Z"}
                });
                vec![(
                    "Vector file",
                    None,
                    native("kunai", "endpoint", &line.to_string()),
                )]
            }
            Record::Pgaudit {
                class,
                command,
                statement,
            } => {
                let sql = num(statement);
                let field = match sql.contains([',', '"', '\n']) {
                    true => format!("\"{}\"", sql.replace('"', "\"\"")),
                    false => sql,
                };
                let audit = format!("AUDIT: SESSION,1,1,{class},{command},,,{field},<not logged>");
                let quoted = audit.replace('"', "\"\"");
                let jsonlog = json!({"timestamp": "2026-01-02 10:00:00.000 UTC", "user": "anna",
                    "dbname": "registry", "remote_host": "10.0.0.11", "session_id": "a1.1",
                    "error_severity": "LOG", "message": audit});
                vec![
                    (
                        "csvlog",
                        Some("postgres-csvlog".into()),
                        format!("2026-01-02 10:00:00.000 UTC,\"anna\",\"registry\",99,\"10.0.0.11:5000\",a1.1,1,\"{command}\",2026-01-02 09:00:00 UTC,1/1,0,LOG,00000,\"{quoted}\",,,,,,,,,\"psql\",\"client backend\",,0"),
                    ),
                    ("jsonlog", Some("postgres-jsonlog".into()), jsonlog.to_string()),
                    ("stderr log via Vector", None, native("postgres", "system", &audit)),
                ]
            }
            Record::Windows {
                id,
                channel,
                provider,
                data,
            } => {
                let data: BTreeMap<&str, String> =
                    data.iter().map(|(k, v)| (k.as_str(), num(v))).collect();
                let mut nxlog = json!({"EventTime": "2026-01-02T10:00:00+00:00", "Hostname": "DC01.contoso.local",
                    "Channel": channel, "SourceName": provider, "EventID": id, "Message": "m"});
                for (k, v) in &data {
                    nxlog[*k] = json!(v);
                }
                let shapes = [
                    (
                        "Winlogbeat",
                        json!({"@timestamp": "2026-01-02T10:00:00.000Z", "message": "m",
                        "winlog": {"event_id": id.to_string(), "channel": channel, "provider_name": provider,
                                   "computer_name": "DC01.contoso.local", "event_data": data}}),
                    ),
                    ("NXLog", nxlog),
                    (
                        "Fluent Bit",
                        json!({"TimeCreated": "2026-01-02 10:00:00 +0000", "Computer": "DC01.contoso.local",
                        "Channel": channel, "ProviderName": provider, "EventID": id, "Message": "m", "EventData": data}),
                    ),
                    (
                        "Vector windows_event_log",
                        json!({"timestamp": "2026-01-02T10:00:00Z", "computer": "DC01.contoso.local",
                        "channel": channel, "provider_name": provider, "event_id": id, "message": "m", "event_data": data}),
                    ),
                ];
                shapes
                    .into_iter()
                    .map(|(l, v): (_, Value)| (l, Some("windows".into()), v.to_string()))
                    .collect()
            }
        }
    }

    /// Decode in every shape. Exactly one event each: a record the decoder drops
    /// or splits must fail here, not look like a quiet rule.
    fn decode(&self, n: usize, at: &str) -> Vec<(&'static str, Event)> {
        self.bodies(n)
            .into_iter()
            .map(|(label, format, body)| {
                let mut evs = decode_with_format(body.as_bytes(), format.as_deref(), false, "prod")
                    .unwrap_or_else(|e| panic!("{at} [{label}]: {e}\n{body}"));
                assert_eq!(evs.len(), 1, "{at} [{label}]: one record, one event");
                (label, evs.remove(0))
            })
            .collect()
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn corpus() -> Corpus {
    let mut all = Corpus::default();
    let dir = root().join("fixtures/detections");
    for entry in std::fs::read_dir(&dir).expect("fixtures/detections exists") {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let c: Corpus = toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        all.case.extend(c.case);
        all.correlation.extend(c.correlation);
    }
    all
}

/// A label or field of the event; `""` when absent.
fn value(ev: &Event, key: &str) -> String {
    match key {
        "host" => ev.host.to_string(),
        "service" => ev.service.to_string(),
        "severity" => ev.severity.to_string(),
        "log_type" => ev.log_type.to_string(),
        k => ev.field(k).unwrap_or_default().to_string(),
    }
}

#[test]
fn every_case_fires_exactly_the_rules_it_names() {
    let detector = Detector::load(&root().join("rules")).expect("rules load");
    let mut wrong = Vec::new();
    for case in corpus().case {
        for (label, ev) in case.record.decode(1, &case.name) {
            let fired: BTreeSet<String> = detector
                .evaluate(&ev)
                .into_iter()
                .map(|d| d.rule_id)
                .collect();
            if fired != case.fires {
                wrong.push(format!(
                    "{} [{label}]\n  want {:?}\n  got  {fired:?}\n  service={} message={}\n  fields={:?}",
                    case.name, case.fires, ev.service, ev.message, ev.fields
                ));
            }
            for (k, want) in &case.expect {
                let got = value(&ev, k);
                if got != *want {
                    wrong.push(format!(
                        "{} [{label}]: {k} = {got:?}, want {want:?}",
                        case.name
                    ));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} mismatches:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn every_shipped_sigma_rule_has_a_case_that_fires_it() {
    let proven: BTreeSet<String> = corpus().case.into_iter().flat_map(|c| c.fires).collect();
    let unproven: Vec<String> = garmr_detect::rule_metas(&root().join("rules"))
        .expect("rules load")
        .into_iter()
        .map(|m| m.id)
        .filter(|id| !proven.contains(id))
        .collect();
    assert!(
        unproven.is_empty(),
        "no raw record is known to fire these rules; add one to fixtures/detections: {unproven:?}"
    );
}

/// All scenarios share one store, because opening a store costs far more than
/// querying one. Each gets a Thursday of its own: some rules treat weekends as
/// outside office hours.
#[tokio::test]
async fn every_correlation_fires_on_its_scenarios_and_only_there() {
    let base = std::env::temp_dir().join(format!("garmr-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mut cfg: Config =
        toml::from_str(&std::fs::read_to_string(root().join("garmr.example.toml")).unwrap())
            .expect("the example config parses");
    cfg.store.warehouse_dir = base.join("wh");
    cfg.store.state_db = base.join("state.redb");
    cfg.store.search_dir = base.join("search");
    let store = Store::open_writable(&cfg).await.expect("store opens");
    let engine = CorrelationEngine::load(&root().join("correlations"));

    let scenarios = corpus().correlation;
    let mut wrong = Vec::new();
    let mut proven = BTreeSet::new();
    for (week, s) in scenarios.iter().enumerate() {
        let start =
            Utc.with_ymd_and_hms(2025, 1, 2, s.hour, 0, 0).unwrap() + Duration::weeks(week as i64);
        let mut events = Vec::new();
        for line in &s.lines {
            for n in 1..=line.repeat {
                // One collector's shape is enough: the Sigma cases above prove
                // that they all decode alike.
                let (_, mut ev) = line.record.decode(n, &s.name).remove(0);
                ev.ts = start + Duration::seconds(events.len() as i64);
                events.push(ev);
            }
        }
        let now = start + Duration::seconds(events.len() as i64 + 1);
        store.events.append(events).await.expect("append");
        let since = (start - Duration::seconds(1)).timestamp_micros();
        let hits = engine.run_all(&store, since, now).await.expect("rules run");
        let fired: BTreeSet<String> = hits.into_iter().map(|d| d.rule_id).collect();
        if fired != s.fires {
            wrong.push(format!(
                "{}\n  want {:?}\n  got  {fired:?}",
                s.name, s.fires
            ));
        }
        proven.extend(fired);
    }
    drop(store);
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        wrong.is_empty(),
        "{} mismatches:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    for rule in engine.rules() {
        assert!(proven.contains(&rule.id), "no scenario fires {}", rule.id);
    }
}
