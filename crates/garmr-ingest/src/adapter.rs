// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Versioned source adapters: pluggable, named+versioned parsers that map a
//! foreign log format into garmr's canonical [`Event`].
//!
//! The native (`/ingest/v1/events`) and syslog paths remain the primary ingest;
//! adapters extend garmr to well-known external schemas without teaching every
//! collector garmr's wire format. Each adapter carries a stable `name` and
//! `version` (recorded as the event's producer class, and — via the store —
//! surfaced in the `parser_name` provenance column), so a downstream schema
//! change is a version bump, not a silent behavior change.
//!
//! Adapters parse defensively over `serde_json::Value`: these schemas are wide
//! and mostly-optional, so a missing field yields a sane default rather than a
//! hard failure. OCSF and OpenTelemetry Logs live here; the product-specific
//! ones (Windows, FortiGate, Cisco ASA, CEF, Microsoft 365, Entra ID) live in
//! [`crate::sources`].
//!
//! Every adapter is reachable on the native endpoint as
//! `POST /ingest/v1/events?format=<name>` and offline as
//! `garmr replay --format <name>`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use garmr_core::{Error, Event, Result};
use serde_json::Value;

use crate::{fields, normalize, sources};

/// A named, versioned parser from a foreign format to canonical events.
pub trait Adapter: Send + Sync {
    /// Stable format identifier (also the event's `source`/producer class).
    fn name(&self) -> &str;
    /// Adapter version — bump on any mapping change.
    fn version(&self) -> &str;
    /// Parse a raw record (a JSON value — object or array) into zero or more
    /// events. `default_environment` fills the environment label when absent.
    fn parse(&self, raw: &[u8], default_environment: &str) -> Result<Vec<Event>>;
    /// [`parse`](Self::parse), refusing a body with more than `max` records.
    ///
    /// The network path uses this. Adapters that can count records before
    /// building events should override it: eight megabytes of `{}` is millions of
    /// records, and the limit is worth little if it is checked after every one of
    /// them has become an [`Event`].
    fn parse_capped(
        &self,
        raw: &[u8],
        default_environment: &str,
        max: usize,
    ) -> Result<Vec<Event>> {
        let events = self.parse(raw, default_environment)?;
        check_count(events.len(), max)?;
        Ok(events)
    }
}

fn check_count(n: usize, max: usize) -> Result<()> {
    if n > max {
        return Err(Error::Ingest(format!(
            "too many events in one request: more than the {max} event limit"
        )));
    }
    Ok(())
}

/// Registry of adapters by format name.
#[derive(Clone, Default)]
pub struct AdapterRegistry {
    by_name: HashMap<String, Arc<dyn Adapter>>,
}

impl AdapterRegistry {
    /// A registry with every built-in adapter registered.
    pub fn with_builtin() -> Self {
        let mut r = AdapterRegistry::default();
        r.register(Arc::new(OcsfAdapter));
        r.register(Arc::new(OtelLogsAdapter));
        r.register(Arc::new(crate::pg::PgCsvlogAdapter));
        r.register(Arc::new(crate::pg::PgJsonlogAdapter));
        for a in sources::json_adapters() {
            r.register(Arc::new(a));
        }
        for a in sources::line_adapters() {
            r.register(Arc::new(a));
        }
        r
    }

    pub fn register(&mut self, adapter: Arc<dyn Adapter>) {
        self.by_name.insert(adapter.name().to_string(), adapter);
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Adapter>> {
        self.by_name.get(name).cloned()
    }

    /// Registered format names, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut n: Vec<String> = self.by_name.keys().cloned().collect();
        n.sort();
        n
    }

    /// Parse `body` with the adapter named `format`.
    pub fn parse(
        &self,
        format: &str,
        body: &[u8],
        default_environment: &str,
    ) -> Result<Vec<Event>> {
        self.named(format)?.parse(body, default_environment)
    }

    /// [`parse`](Self::parse) for an untrusted body: at most `max` records.
    pub fn parse_capped(
        &self,
        format: &str,
        body: &[u8],
        default_environment: &str,
        max: usize,
    ) -> Result<Vec<Event>> {
        self.named(format)?
            .parse_capped(body, default_environment, max)
    }

    fn named(&self, format: &str) -> Result<Arc<dyn Adapter>> {
        self.get(format).ok_or_else(|| {
            Error::Ingest(format!(
                "unknown adapter format '{format}' (known: {})",
                self.names().join(", ")
            ))
        })
    }
}

/// An adapter whose body is JSON records, each mapped on its own.
pub struct JsonAdapter {
    pub name: &'static str,
    pub version: &'static str,
    pub map: fn(&Value, &str) -> Event,
}

impl Adapter for JsonAdapter {
    fn name(&self) -> &str {
        self.name
    }
    fn version(&self) -> &str {
        self.version
    }
    fn parse(&self, raw: &[u8], env: &str) -> Result<Vec<Event>> {
        self.parse_capped(raw, env, usize::MAX)
    }
    fn parse_capped(&self, raw: &[u8], env: &str, max: usize) -> Result<Vec<Event>> {
        parse_json_records(raw, max, |v| (self.map)(v, env))
    }
}

/// An adapter whose body is text, one record per line.
pub struct LineAdapter {
    pub name: &'static str,
    pub version: &'static str,
    pub map: fn(&str, &str) -> Event,
}

impl Adapter for LineAdapter {
    fn name(&self) -> &str {
        self.name
    }
    fn version(&self) -> &str {
        self.version
    }
    fn parse(&self, raw: &[u8], env: &str) -> Result<Vec<Event>> {
        self.parse_capped(raw, env, usize::MAX)
    }
    fn parse_capped(&self, raw: &[u8], env: &str, max: usize) -> Result<Vec<Event>> {
        // Lossy on purpose: a firewall that logs one Latin-1 byte must not have
        // its whole batch refused.
        let text = String::from_utf8_lossy(raw);
        let lines = || text.lines().filter(|l| !l.trim().is_empty());
        check_count(lines().take(max.saturating_add(1)).count(), max)?;
        Ok(lines().map(|l| (self.map)(l, env)).collect())
    }
}

/// Map every JSON record in `body` through `one`.
///
/// Accepts the framings the supported shippers use: one object, an array of
/// objects, newline-delimited objects, and Azure's `{"records": [...]}` envelope.
fn parse_json_records<F>(body: &[u8], max: usize, one: F) -> Result<Vec<Event>>
where
    F: Fn(&Value) -> Event,
{
    let mut records = Vec::new();
    for v in serde_json::Deserializer::from_slice(body).into_iter::<Value>() {
        match v.map_err(|e| Error::Ingest(format!("json decode: {e}")))? {
            Value::Array(items) => {
                for item in items {
                    push_record(item, &mut records)?;
                }
            }
            v => push_record(v, &mut records)?,
        }
        check_count(records.len(), max)?;
    }
    if records.is_empty() && body.iter().all(u8::is_ascii_whitespace) {
        return Err(Error::Ingest("expected a JSON object or array".into()));
    }
    Ok(records.iter().map(one).collect())
}

fn push_record(v: Value, out: &mut Vec<Value>) -> Result<()> {
    match v {
        Value::Object(mut m) => {
            if matches!(m.get("records"), Some(Value::Array(a)) if a.iter().all(Value::is_object)) {
                if let Some(Value::Array(inner)) = m.remove("records") {
                    out.extend(inner);
                }
            } else {
                out.push(Value::Object(m));
            }
            Ok(())
        }
        _ => Err(Error::Ingest("expected a JSON object or array".into())),
    }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for k in path {
        cur = cur.get(k)?;
    }
    cur.as_str()
}

fn insert_if(map: &mut BTreeMap<String, String>, key: &str, val: Option<&str>) {
    if let Some(s) = val {
        if !s.is_empty() {
            map.insert(key.to_string(), s.to_string());
        }
    }
}

// ---- OCSF ------------------------------------------------------------------

/// OCSF (Open Cybersecurity Schema Framework) JSON events. Maps the common
/// top-level classification + endpoints + actor into the six-label model; the
/// class/category/activity ids and network/identity fields go into `fields`.
pub struct OcsfAdapter;

impl OcsfAdapter {
    fn severity(v: &Value) -> String {
        if let Some(s) = v.get("severity").and_then(Value::as_str) {
            return s.to_ascii_lowercase();
        }
        // OCSF severity_id: 1 Informational … 6 Fatal.
        match v.get("severity_id").and_then(Value::as_i64) {
            Some(1) => "info",
            Some(2) => "low",
            Some(3) => "medium",
            Some(4) => "high",
            Some(5) => "critical",
            Some(6) => "fatal",
            _ => "info",
        }
        .to_string()
    }

    /// Event time. OCSF defines `time` as epoch milliseconds and `time_dt` as its
    /// RFC 3339 twin, but pipelines routinely put an ISO string in `time` — the
    /// shipped templates did, and every event they sent was stamped with receive
    /// time, so a replayed or delayed log lost when it happened.
    fn time(v: &Value) -> DateTime<Utc> {
        let now = Utc::now();
        ["time", "time_dt"]
            .iter()
            .filter_map(|k| sources::scalar(v.get(k)?))
            .find_map(|s| normalize::timestamp(&s, now))
            .unwrap_or(now)
    }

    /// OCSF `status` / `status_id` (1 Success, 2 Failure) as garmr's outcome.
    fn outcome(v: &Value) -> Option<&'static str> {
        match v.get("status").and_then(Value::as_str) {
            Some(s) if s.eq_ignore_ascii_case("success") => Some("success"),
            Some(s) if s.eq_ignore_ascii_case("failure") => Some("failure"),
            _ => match v.get("status_id").and_then(Value::as_i64) {
                Some(1) => Some("success"),
                Some(2) => Some("failure"),
                _ => None,
            },
        }
    }

    fn to_event(v: &Value, default_environment: &str) -> Event {
        let host = str_at(v, &["device", "hostname"])
            .or_else(|| str_at(v, &["device", "name"]))
            .or_else(|| str_at(v, &["src_endpoint", "hostname"]))
            .unwrap_or("unknown")
            .to_string();
        let service = str_at(v, &["metadata", "product", "name"])
            .or_else(|| v.get("class_name").and_then(Value::as_str))
            .unwrap_or_default()
            .to_string();
        let message = v
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| v.get("class_name").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();

        let mut fields = BTreeMap::new();
        insert_if(&mut fields, "src_ip", str_at(v, &["src_endpoint", "ip"]));
        insert_if(&mut fields, "dst_ip", str_at(v, &["dst_endpoint", "ip"]));
        // `actor.user` did it; the top-level `user` is who it was done TO. In an
        // Authentication event there is often only the latter, and then the two
        // are the same person — reading only `actor` left those events anonymous.
        let named = |path: &[&str]| {
            let mut p = path.to_vec();
            p.push("name");
            str_at(v, &p).filter(|s| !s.is_empty()).or_else(|| {
                *p.last_mut()? = "email_addr";
                str_at(v, &p).filter(|s| !s.is_empty())
            })
        };
        let (actor, subject) = (named(&["actor", "user"]), named(&["user"]));
        insert_if(&mut fields, "user", actor.or(subject));
        insert_if(
            &mut fields,
            "target_user",
            subject.filter(|s| actor.is_some_and(|a| a != *s)),
        );
        for (key, path) in [
            ("ocsf_class", &["class_name"][..]),
            ("ocsf_category", &["category_name"]),
            ("ocsf_activity", &["activity_name"]),
            ("status", &["status"]),
            ("status_detail", &["status_detail"]),
        ] {
            insert_if(&mut fields, key, str_at(v, path));
        }
        // The API call is the specific verb; `activity_name` is the class's
        // coarse one (Create/Update/…) unless the pipeline put the call there.
        insert_if(
            &mut fields,
            "action",
            str_at(v, &["api", "operation"]).or_else(|| str_at(v, &["activity_name"])),
        );
        insert_if(&mut fields, "outcome", Self::outcome(v));
        // `unmapped` is where a pipeline puts what OCSF has no home for — for a
        // mailbox rule, the parameters that say whether it forwards mail out.
        // Dropping it left the event naming the operation but not the crime.
        if let Some(u) = v.get("unmapped") {
            sources::flatten("unmapped", u, &mut fields);
        }
        // Backfill extractable fields from the message when the structured form
        // did not carry them (keeps detection/triage working).
        if !fields.contains_key("src_ip") {
            for (k, val) in fields::extract(&message) {
                fields.entry(k).or_insert(val);
            }
        }

        Event {
            ts: Self::time(v),
            host: host.into(),
            service: service.into(),
            source: "ocsf".into(),
            environment: default_environment.into(),
            severity: Self::severity(v).into(),
            log_type: "security_alert".into(),
            message,
            fields,
        }
    }
}

impl Adapter for OcsfAdapter {
    fn name(&self) -> &str {
        "ocsf"
    }
    /// 1.1: string times, `status`/`outcome`, `action`, `unmapped.*`, `user.name`.
    fn version(&self) -> &str {
        "1.1"
    }
    fn parse(&self, raw: &[u8], default_environment: &str) -> Result<Vec<Event>> {
        self.parse_capped(raw, default_environment, usize::MAX)
    }
    fn parse_capped(&self, raw: &[u8], env: &str, max: usize) -> Result<Vec<Event>> {
        parse_json_records(raw, max, |v| Self::to_event(v, env))
    }
}

// ---- OpenTelemetry Logs ----------------------------------------------------

/// OpenTelemetry log records (OTLP/JSON, per-record shape). Reads
/// `timeUnixNano`, `severityText`, `body.stringValue`, and the `attributes`
/// key/value list (host.name, service.name, and the rest flattened into
/// `fields`).
pub struct OtelLogsAdapter;

impl OtelLogsAdapter {
    /// Flatten an OTLP attribute list (`[{key, value:{stringValue|intValue|…}}]`)
    /// into a string map.
    fn attributes(v: &Value) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(arr) = v.get("attributes").and_then(Value::as_array) {
            for a in arr {
                let Some(key) = a.get("key").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(val) = a.get("value").and_then(Self::any_value) {
                    out.insert(key.to_string(), val);
                }
            }
        }
        out
    }

    /// Render an OTLP `AnyValue` as a string (string/int/double/bool).
    fn any_value(v: &Value) -> Option<String> {
        if let Some(s) = v.get("stringValue").and_then(Value::as_str) {
            return Some(s.to_string());
        }
        if let Some(n) = v.get("intValue") {
            return Some(
                n.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| n.to_string()),
            );
        }
        if let Some(n) = v.get("doubleValue") {
            return Some(n.to_string());
        }
        if let Some(b) = v.get("boolValue").and_then(Value::as_bool) {
            return Some(b.to_string());
        }
        None
    }

    fn to_event(v: &Value, default_environment: &str) -> Event {
        // timeUnixNano may be a JSON string or number (protobuf-JSON uses strings
        // for 64-bit ints).
        let nanos = v
            .get("timeUnixNano")
            .or_else(|| v.get("observedTimeUnixNano"))
            .and_then(|t| {
                t.as_i64()
                    .or_else(|| t.as_str().and_then(|s| s.parse().ok()))
            });
        let ts = nanos
            .map(DateTime::<Utc>::from_timestamp_nanos)
            .unwrap_or_else(Utc::now);

        let message = str_at(v, &["body", "stringValue"])
            .or_else(|| v.get("body").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();

        let mut attrs = Self::attributes(v);
        let host = attrs
            .remove("host.name")
            .or_else(|| attrs.remove("host.id"))
            .unwrap_or_else(|| "unknown".to_string());
        let service = attrs.remove("service.name").unwrap_or_default();
        let service = normalize::service(&service).to_string();

        // Remaining attributes become fields; backfill from the message too.
        let mut fields = attrs;
        for (k, val) in fields::extract(&message) {
            fields.entry(k).or_insert(val);
        }
        if let Some(t) = v.get("traceId").and_then(Value::as_str) {
            if !t.is_empty() {
                fields.insert("trace_id".to_string(), t.to_string());
            }
        }

        Event {
            ts,
            host: host.into(),
            service: service.into(),
            source: "otel".into(),
            environment: default_environment.into(),
            severity: v
                .get("severityText")
                .and_then(Value::as_str)
                .unwrap_or("info")
                .to_ascii_lowercase()
                .into(),
            log_type: "app".into(),
            message,
            fields,
        }
    }
}

impl Adapter for OtelLogsAdapter {
    fn name(&self) -> &str {
        "otel"
    }
    fn version(&self) -> &str {
        "1.0"
    }
    fn parse(&self, raw: &[u8], default_environment: &str) -> Result<Vec<Event>> {
        self.parse_capped(raw, default_environment, usize::MAX)
    }
    fn parse_capped(&self, raw: &[u8], env: &str, max: usize) -> Result<Vec<Event>> {
        parse_json_records(raw, max, |v| Self::to_event(v, env))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lists_builtins() {
        let r = AdapterRegistry::with_builtin();
        assert_eq!(
            r.names(),
            [
                "cef",
                "cisco-asa",
                "entra",
                "fortigate",
                "m365",
                "ocsf",
                "otel",
                "postgres-csvlog",
                "postgres-jsonlog",
                "syslog",
                "windows",
            ]
        );
        assert_eq!(r.get("ocsf").unwrap().version(), "1.1");
        assert!(r.get("nope").is_none());
    }

    #[test]
    fn ocsf_maps_endpoints_actor_and_severity() {
        let body = br#"{
            "class_name":"Authentication","category_name":"IAM",
            "activity_name":"Logon","severity_id":4,"time":1700000000000,
            "message":"Failed logon",
            "device":{"hostname":"win-dc-01"},
            "src_endpoint":{"ip":"10.0.0.9"},
            "dst_endpoint":{"ip":"10.0.0.1"},
            "actor":{"user":{"name":"administrator"}},
            "metadata":{"product":{"name":"WinLogon"}}
        }"#;
        let ev = &AdapterRegistry::with_builtin()
            .parse("ocsf", body, "prod")
            .unwrap()[0];
        assert_eq!(ev.host, "win-dc-01");
        assert_eq!(ev.service, "WinLogon");
        assert_eq!(ev.source, "ocsf");
        assert_eq!(ev.severity, "high");
        assert_eq!(ev.log_type, "security_alert");
        assert_eq!(ev.src_ip(), Some("10.0.0.9"));
        assert_eq!(ev.field("dst_ip"), Some("10.0.0.1"));
        assert_eq!(ev.field("user"), Some("administrator"));
        assert_eq!(ev.field("ocsf_class"), Some("Authentication"));
        assert_eq!(ev.ts.timestamp_millis(), 1_700_000_000_000);
    }

    #[test]
    fn ocsf_array_and_message_fallback() {
        let body = br#"[{"class_name":"NetworkActivity","message":"conn from 8.8.8.8"}]"#;
        let evs = OcsfAdapter.parse(body, "lab").unwrap();
        assert_eq!(evs.len(), 1);
        // src_ip backfilled from the message when not structured.
        assert_eq!(evs[0].src_ip(), Some("8.8.8.8"));
        assert_eq!(evs[0].environment, "lab");
    }

    #[test]
    fn ocsf_reads_every_time_spelling() {
        // Guards: `time` read as an integer only, so every event from the shipped
        // templates (ISO strings) was stamped with receive time.
        for time in [
            r#""time":1700000000000"#,
            r#""time":"1700000000000""#,
            r#""time":"2023-11-14T22:13:20Z""#,
            r#""time_dt":"2023-11-14T23:13:20+01:00""#,
        ] {
            let body = format!(r#"{{{time},"message":"m"}}"#);
            let ev = &OcsfAdapter.parse(body.as_bytes(), "p").unwrap()[0];
            assert_eq!(ev.ts.timestamp(), 1_700_000_000, "{time}");
        }
    }

    #[test]
    fn ocsf_keeps_the_outcome_the_subject_and_the_unmapped_remainder() {
        let body = br#"{"status":"Failure","activity_name":"Logon","message":"m",
            "user":{"name":"bob@example.com"},
            "unmapped":{"appId":7,"nested":{"deep":"x"},"list":[1,2],"none":null}}"#;
        let ev = &OcsfAdapter.parse(body, "p").unwrap()[0];
        // No actor: the authenticating subject IS the user.
        assert_eq!(ev.field("user"), Some("bob@example.com"));
        assert_eq!(ev.field("target_user"), None);
        assert_eq!(ev.field("outcome"), Some("failure"));
        assert_eq!(ev.field("action"), Some("Logon"));
        assert_eq!(ev.field("unmapped.appId"), Some("7"));
        assert_eq!(ev.field("unmapped.nested.deep"), Some("x"));
        assert_eq!(ev.field("unmapped.list"), Some("[1,2]"));
        assert_eq!(ev.field("unmapped.none"), None);

        // Both present and different: who did it, and to whom.
        let body = br#"{"message":"m","actor":{"user":{"name":"admin"}},"user":{"name":"bob"}}"#;
        let ev = &OcsfAdapter.parse(body, "p").unwrap()[0];
        assert_eq!(ev.field("user"), Some("admin"));
        assert_eq!(ev.field("target_user"), Some("bob"));
    }

    #[test]
    fn json_bodies_arrive_in_every_framing_shippers_use() {
        for body in [
            r#"{"message":"a"}{"message":"b"}"#,
            "{\"message\":\"a\"}\n{\"message\":\"b\"}\n",
            r#"[{"message":"a"},{"message":"b"}]"#,
            r#"{"records":[{"message":"a"},{"message":"b"}]}"#,
        ] {
            let evs = OcsfAdapter.parse(body.as_bytes(), "p").unwrap();
            let got: Vec<&str> = evs.iter().map(|e| e.message.as_str()).collect();
            assert_eq!(got, ["a", "b"], "{body}");
        }
        for bad in ["", "3", "[1]", "{\"message\":"] {
            assert!(OcsfAdapter.parse(bad.as_bytes(), "p").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn otel_reads_body_attrs_and_string_nanos() {
        let body = br#"{
            "timeUnixNano":"1700000000000000000",
            "severityText":"ERROR",
            "body":{"stringValue":"disk failure on 10.1.2.3"},
            "attributes":[
                {"key":"host.name","value":{"stringValue":"node7"}},
                {"key":"service.name","value":{"stringValue":"kubelet"}},
                {"key":"k8s.pod","value":{"stringValue":"api-abc"}}
            ],
            "traceId":"abc123"
        }"#;
        let ev = &OtelLogsAdapter.parse(body, "prod").unwrap()[0];
        assert_eq!(ev.host, "node7");
        assert_eq!(ev.service, "kubelet");
        assert_eq!(ev.source, "otel");
        assert_eq!(ev.severity, "error");
        assert_eq!(ev.message, "disk failure on 10.1.2.3");
        assert_eq!(ev.field("k8s.pod"), Some("api-abc"));
        assert_eq!(ev.field("trace_id"), Some("abc123"));
        assert_eq!(ev.src_ip(), Some("10.1.2.3")); // backfilled from body
        assert_eq!(ev.ts.timestamp(), 1_700_000_000);
    }

    #[test]
    fn unknown_format_errors() {
        assert!(AdapterRegistry::with_builtin()
            .parse("bogus", b"{}", "prod")
            .is_err());
    }

    /// The OCSF-first source strategy, tested against the shapes real pipelines
    /// emit rather than against hand-written ideal input.
    ///
    /// The claim these guard is "anything Cribl/Vector can shape to OCSF gets
    /// in" — which is worth nothing unless the resulting event carries the
    /// fields detection and triage actually key on. A fixture that parses but
    /// yields an event with no user and no source IP would satisfy a naive test
    /// and be useless in production.
    mod ocsf_source_pipelines {
        use super::*;

        fn parse_fixture(name: &str) -> Event {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/ocsf/").to_string();
            let raw = std::fs::read(format!("{path}{name}"))
                .unwrap_or_else(|e| panic!("fixture {name}: {e}"));
            let mut evs = OcsfAdapter
                .parse(&raw, "prod")
                .unwrap_or_else(|e| panic!("fixture {name} failed to parse: {e}"));
            assert_eq!(evs.len(), 1, "one record should yield one event");
            evs.pop().unwrap()
        }

        #[test]
        fn cloudtrail_console_login_carries_the_fields_detection_needs() {
            let e = parse_fixture("cloudtrail-console-login-failure.json");
            // The three that matter: who, from where, and on what. A rule keyed
            // on any of these is a large share of the community corpus.
            assert_eq!(e.fields.get("user").map(String::as_str), Some("deploy-bot"));
            assert_eq!(
                e.fields.get("src_ip").map(String::as_str),
                Some("203.0.113.42")
            );
            assert_eq!(e.host.as_str(), "signin.amazonaws.com");
            // Product name becomes the service, so per-source rules and the
            // ingest-health view can distinguish CloudTrail from Okta.
            assert_eq!(e.service.as_str(), "AWS CloudTrail");
            assert_eq!(e.severity.as_str(), "medium");
            assert_eq!(
                e.fields.get("ocsf_class").map(String::as_str),
                Some("Authentication")
            );
        }

        #[test]
        fn okta_mfa_denial_carries_the_identity_and_address() {
            let e = parse_fixture("okta-mfa-denied.json");
            assert_eq!(
                e.fields.get("user").map(String::as_str),
                Some("henrik@vetra.se")
            );
            assert_eq!(
                e.fields.get("src_ip").map(String::as_str),
                Some("198.51.100.7")
            );
            assert_eq!(e.service.as_str(), "Okta");
            assert_eq!(e.severity.as_str(), "high");
        }

        #[test]
        fn m365_inbox_rule_carries_actor_ip_and_high_severity() {
            // New-InboxRule is the classic BEC persistence move (forward+delete)
            // — the fixture is the pipeline's output for exactly that, and it
            // must arrive triage-ready: who, from where, on which workload, HIGH.
            let e = parse_fixture("m365-mailbox-rule.json");
            assert_eq!(
                e.fields.get("user").map(String::as_str),
                Some("eve@vetra.se")
            );
            assert_eq!(
                e.fields.get("src_ip").map(String::as_str),
                Some("198.51.100.23")
            );
            assert_eq!(e.host.as_str(), "Exchange");
            assert_eq!(e.service.as_str(), "Microsoft 365");
            assert_eq!(e.severity.as_str(), "high");
            // When it happened, whether it worked, and the one detail that makes
            // it an incident: where the mail is being sent.
            assert_eq!(e.ts.to_rfc3339(), "2026-08-15T05:41:19+00:00");
            assert_eq!(e.field("outcome"), Some("success"));
            assert_eq!(e.field("action"), Some("New-InboxRule"));
            assert!(e
                .field("unmapped.Parameters")
                .is_some_and(|p| p.contains("ForwardTo")));
        }

        #[test]
        fn both_fixtures_land_in_the_same_normalised_shape() {
            // The point of the OCSF-first strategy: two structurally different
            // producers (an AWS API audit and an identity provider) become the
            // same event shape, so one rule can span both without a per-source
            // mapping pipeline.
            for f in [
                "cloudtrail-console-login-failure.json",
                "okta-mfa-denied.json",
                "m365-mailbox-rule.json",
            ] {
                let e = parse_fixture(f);
                assert_eq!(e.source.as_str(), "ocsf", "{f}");
                assert_eq!(e.log_type.as_str(), "security_alert", "{f}");
                assert_eq!(e.environment.as_str(), "prod", "{f}");
                assert!(!e.message.is_empty(), "{f} lost its message");
                assert!(e.fields.contains_key("user"), "{f} has no actor");
            }
        }
    }
}
