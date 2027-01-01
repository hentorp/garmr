// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The Loki push receiver holds a shipper to the collector registry exactly as the
//! native endpoint does.
//!
//! These drive the real `run_loki` server over a TCP socket with raw HTTP/1.1, so
//! what is tested is the answer Grafana Alloy or Vector would get.
#![cfg(feature = "loki-compat")]

use garmr_core::{CollectorRegistry, Event, SharedCollectors};
use garmr_ingest::{IngestAudit, IngestAuditor, IngestBatch};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// What reached the pipeline: the events and the collector id stamped on them.
type Delivered = (Vec<Event>, Option<String>);
/// An audited refusal: the action and the collector it names.
type Refusal = (&'static str, Option<String>);

struct Receiver {
    addr: String,
    delivered: mpsc::Receiver<Delivered>,
    audited: Arc<Mutex<Vec<Refusal>>>,
    collectors: Arc<SharedCollectors>,
}

/// Start `run_loki` on a free loopback port with a pipeline that acknowledges every
/// batch as persisted.
async fn start(registry: CollectorRegistry) -> Receiver {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let (tx, mut batches) = mpsc::channel::<IngestBatch>(16);
    let (seen, delivered) = mpsc::channel(16);
    tokio::spawn(async move {
        while let Some(batch) = batches.recv().await {
            let _ = seen.send((batch.events, batch.collector_id)).await;
            if let Some(ack) = batch.ack {
                let _ = ack.send(Ok(()));
            }
        }
    });

    let audited = Arc::new(Mutex::new(Vec::new()));
    let log = audited.clone();
    let auditor = IngestAuditor::new(Arc::new(move |a: IngestAudit| {
        log.lock().unwrap().push((a.action, a.collector));
    }));
    let collectors = SharedCollectors::new(registry);
    let (bind, shared) = (addr.clone(), collectors.clone());
    tokio::spawn(async move {
        let _ = garmr_ingest::run_loki(&bind, tx, "test".to_string(), shared, auditor).await;
    });

    for _ in 0..200 {
        if TcpStream::connect(&addr).await.is_ok() {
            return Receiver {
                addr,
                delivered,
                audited,
                collectors,
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the loki receiver never came up on {addr}");
}

/// POST `body` to the push endpoint and return the HTTP status.
async fn push(addr: &str, token: Option<&str>, content_type: &str, body: &[u8]) -> u16 {
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "POST /loki/api/v1/push HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nConnection: close\r\n{auth}\r\n",
        body.len()
    );
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(head.as_bytes()).await.expect("write head");
    s.write_all(body).await.expect("write body");
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.expect("read response");
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .expect("a status line")
}

/// A JSON push with one stream per source, one line in each.
fn streams(sources: &[&str]) -> Vec<u8> {
    let streams: Vec<String> = sources
        .iter()
        .map(|s| {
            format!(
                r#"{{"stream":{{"host":"h1","source":"{s}"}},"values":[["1720000000000000000","a line"]]}}"#
            )
        })
        .collect();
    format!(r#"{{"streams":[{}]}}"#, streams.join(",")).into_bytes()
}

fn registry(json: &str) -> CollectorRegistry {
    let mut r = CollectorRegistry::new();
    r.add_json(json).expect("valid collector json");
    r
}

const JSON: &str = "application/json";
const ONE: &str = r#"[{"id":"alloy-01","token":"test-token","sources":["journald"]}]"#;

#[tokio::test]
async fn a_push_without_a_valid_token_is_refused() {
    let mut r = start(registry(ONE)).await;
    let body = streams(&["journald"]);
    assert_eq!(push(&r.addr, None, JSON, &body).await, 401);
    assert_eq!(push(&r.addr, Some("wrong"), JSON, &body).await, 401);
    assert_eq!(push(&r.addr, Some(""), JSON, &body).await, 401);
    assert!(r.delivered.try_recv().is_err(), "nothing may be stored");
    assert_eq!(
        *r.audited.lock().unwrap(),
        [("ingest.auth_denied", None)],
        "the refusals are audited, coalesced into one record"
    );
}

/// A broken body without a token answers 401, not 400: nothing is decompressed or
/// parsed for a sender that has not said who it is.
#[tokio::test]
async fn the_token_is_checked_before_the_body_is_read() {
    let r = start(registry(ONE)).await;
    for content_type in [JSON, "application/x-protobuf"] {
        assert_eq!(push(&r.addr, None, content_type, b"{ broken").await, 401);
        assert_eq!(
            push(&r.addr, Some("test-token"), content_type, b"{ broken").await,
            400
        );
    }
}

#[tokio::test]
async fn a_valid_push_is_stored_under_the_collectors_id() {
    let mut r = start(registry(ONE)).await;
    let body = streams(&["journald"]);
    assert_eq!(push(&r.addr, Some("test-token"), JSON, &body).await, 204);
    let (events, collector) = r.delivered.recv().await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].source, "journald");
    assert_eq!(collector.as_deref(), Some("alloy-01"));
}

/// One forbidden stream refuses the whole push, so a forged source never lands and
/// the allowed lines beside it are not half-stored.
#[tokio::test]
async fn a_source_outside_the_collectors_list_refuses_the_push() {
    let mut r = start(registry(ONE)).await;
    let body = streams(&["journald", "auditd"]);
    assert_eq!(push(&r.addr, Some("test-token"), JSON, &body).await, 403);
    assert!(r.delivered.try_recv().is_err());
    assert_eq!(
        *r.audited.lock().unwrap(),
        [("ingest.source_denied", Some("alloy-01".to_string()))]
    );
}

/// The list is held against the source an event is STORED with. An adapter sets its
/// own, so the stream label alone must neither open nor be enough.
#[tokio::test]
async fn the_source_is_the_one_the_event_gets() {
    let line = r#"{"timestamp":"2024-06-01 12:00:00.123 UTC","user":"app","dbname":"registry","pid":1,"error_severity":"LOG","message":"AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.persons,SELECT 1,<none>"}"#;
    let body = serde_json::to_vec(&serde_json::json!({"streams":[{
        "stream": {"host":"db01","source":"postgres-jsonlog"},
        "values": [["1720000000000000000", line]],
    }]}))
    .unwrap();

    let by_label = r#"[{"id":"db","token":"test-token","sources":["postgres-jsonlog"]}]"#;
    let r = start(registry(by_label)).await;
    assert_eq!(push(&r.addr, Some("test-token"), JSON, &body).await, 403);

    let by_event = r#"[{"id":"db","token":"test-token","sources":["pgaudit"]}]"#;
    let mut r = start(registry(by_event)).await;
    assert_eq!(push(&r.addr, Some("test-token"), JSON, &body).await, 204);
    let (events, _) = r.delivered.recv().await.unwrap();
    assert_eq!(events[0].source, "pgaudit");
}

/// A registry reloaded to nothing is an outage, never an open door.
#[tokio::test]
async fn removing_a_collector_takes_effect_on_the_next_push() {
    let mut r = start(registry(ONE)).await;
    let body = streams(&["journald"]);
    assert_eq!(push(&r.addr, Some("test-token"), JSON, &body).await, 204);
    r.delivered.recv().await.unwrap();

    r.collectors.swap(CollectorRegistry::new());
    assert_eq!(push(&r.addr, Some("test-token"), JSON, &body).await, 401);
    assert_eq!(push(&r.addr, None, JSON, &body).await, 401);
    assert!(r.delivered.try_recv().is_err());
}

/// Without collectors nothing changes: a push needs no token and carries no id.
/// `garmr serve` allows that only on a loopback address.
#[tokio::test]
async fn without_collectors_a_push_needs_no_token() {
    let mut r = start(CollectorRegistry::new()).await;
    assert_eq!(
        push(&r.addr, None, JSON, &streams(&["anything"])).await,
        204
    );
    let (events, collector) = r.delivered.recv().await.unwrap();
    assert_eq!(events[0].source, "anything");
    assert_eq!(collector, None);
}
