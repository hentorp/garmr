// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The HTTP ingest servers: the native canonical endpoint and (opt-in) the Loki push
//! endpoint. The syslog listeners are in [`crate::syslog_server`].
//!
//! Every path decodes to a batch of [`Event`]s and forwards it on a channel —
//! `garmr serve` owns the receiver and fans each batch to the store and the
//! detector. Ingest never touches storage directly, so it stays testable and
//! the back-pressure of a full channel is the only coupling.
//!
//! The HTTP paths acknowledge **after persistence**: the success status is sent
//! only once the pipeline reports the batch durably appended, so a crash can't
//! silently drop batches that were already ACKed — the sender retries anything
//! unacknowledged, giving at-least-once delivery. Syslog is fire-and-forget by
//! nature (`ack: None`).
//!
//! The native endpoint (`/ingest/v1/events`) is the vendor-neutral primary path.
//! The Loki push endpoint is compiled only under the `loki-compat` feature, for
//! environments still fanning in through Grafana Alloy's `loki.write`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, FromRequest, RawQuery, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use garmr_core::{Error, Event, Result};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Semaphore};

#[cfg(not(feature = "loki-compat"))]
use crate::native;
use crate::tls::Tls;
#[cfg(feature = "loki-compat")]
use crate::{loki, native};

/// One ingested batch on its way to the pipeline. `ack` (when present) is
/// resolved after the batch is persisted — `Ok` maps to HTTP 204, `Err` to 500
/// so the shipper retries.
pub struct IngestBatch {
    pub events: Vec<Event>,
    pub ack: Option<oneshot::Sender<std::result::Result<(), String>>>,
    /// The AUTHENTICATED collector id that delivered this batch (Phase 12), or
    /// `None` when unauthenticated (default-off).
    pub collector_id: Option<String>,
}

impl IngestBatch {
    /// A batch with no delivery acknowledgement (syslog, tests).
    pub fn fire_and_forget(events: Vec<Event>) -> Self {
        Self {
            events,
            ack: None,
            collector_id: None,
        }
    }
}

/// The channel batches of ingested events are pushed onto.
pub type EventSink = mpsc::Sender<IngestBatch>;

/// A denied/anomalous ingest event to record (kept small so garmr-ingest needs
/// no garmr-audit dep; the CLI maps it onto the ledger).
pub struct IngestAudit {
    pub action: &'static str,
    pub collector: Option<String>,
    pub reason: String,
}

/// Observes a per-collector batch sequence AFTER the batch is durably persisted
/// (Phase 12 delivery observability). Implemented by the CLI against the state
/// store, so garmr-ingest stays store- and audit-agnostic. Only ever called with
/// an AUTHENTICATED collector id (FIX#4: no sequence tracking for unauthenticated
/// ingest, and the seq/epoch headers are ignored without a trusted collector).
pub trait IngestSeqObserver: Send + Sync {
    fn observe(&self, collector_id: &str, epoch: u64, seq: u64);
}

/// The audit callback + its rate limiters, so an attacker flooding bad-token POSTs
/// can't force one synchronous ledger append per request (FIX#5). Fires at most
/// once per window per class with an aggregated count.
///
/// Two DISTINCT denial classes are kept separate, each with its own limiter and
/// action, so a source-binding violation (a VALID collector asserting a forbidden
/// source — exactly the attack Phase 12 defends against) is never mislabeled as
/// "unauthenticated" and can neither be merged with nor suppressed by an
/// unauthenticated bad-token flood sharing one counter.
#[derive(Clone)]
pub struct IngestAuditor {
    sink: Arc<dyn Fn(IngestAudit) + Send + Sync>,
    auth: Arc<DenyLimiter>,
    source: Arc<DenyLimiter>,
    /// The most recent (collector_id, source) that a binding violation named — the
    /// representative example carried on the aggregated source-denied line.
    last_source: Arc<std::sync::Mutex<(String, String)>>,
}

pub(crate) struct DenyLimiter {
    window_secs: u64,
    last_flush: std::sync::atomic::AtomicU64,
    suppressed: std::sync::atomic::AtomicU64,
}

impl DenyLimiter {
    pub(crate) fn new(window_secs: u64) -> Self {
        Self {
            window_secs,
            last_flush: std::sync::atomic::AtomicU64::new(0),
            suppressed: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Count this event; return `Some(aggregated_count)` on the call that crosses
    /// the window boundary (and should emit), `None` otherwise.
    pub(crate) fn bump(&self) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        self.suppressed.fetch_add(1, Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self.last_flush.load(Relaxed);
        if now >= last + self.window_secs
            && self
                .last_flush
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
        {
            Some(self.suppressed.swap(0, Relaxed))
        } else {
            None
        }
    }
}

impl IngestAuditor {
    pub fn new(sink: Arc<dyn Fn(IngestAudit) + Send + Sync>) -> Self {
        Self {
            sink,
            auth: Arc::new(DenyLimiter::new(60)),
            source: Arc::new(DenyLimiter::new(60)),
            last_source: Arc::new(std::sync::Mutex::new((String::new(), String::new()))),
        }
    }

    /// A no-op auditor: accepts every record and drops it.
    ///
    /// Used by `tests/native_auth_e2e.rs`, which drives the real `run_ingest`
    /// server over a socket to prove the collector-auth contract and has no
    /// ledger to write to. Do not delete as dead code — the consumer lives in
    /// the public tree's test suite.
    pub fn noop() -> Self {
        Self::new(Arc::new(|_| {}))
    }

    /// An UNAUTHENTICATED / unrecognized-token rejection (no collector resolved).
    fn record_denied(&self, collector: Option<String>) {
        if let Some(count) = self.auth.bump() {
            (self.sink)(IngestAudit {
                action: "ingest.auth_denied",
                collector,
                reason: format!("{count} unauthenticated ingest request(s) in the last window"),
            });
        }
    }

    /// A SOURCE-BINDING violation: an AUTHENTICATED collector asserted a source
    /// outside its allowlist. Its own action + counter (never folded into the
    /// unauthenticated bucket); the reason names the collector and an example
    /// forbidden source (neither is a secret) but never the token.
    fn record_source_denied(&self, collector_id: &str, source: &str) {
        if let Ok(mut last) = self.last_source.lock() {
            *last = (collector_id.to_string(), source.to_string());
        }
        if let Some(count) = self.source.bump() {
            let (cid, src) = self
                .last_source
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            (self.sink)(IngestAudit {
                action: "ingest.source_denied",
                collector: Some(cid.clone()),
                reason: format!(
                    "{count} forbidden-source assertion(s) in the last window \
                     (e.g. collector '{cid}' attempted source '{src}')"
                ),
            });
        }
    }
}

#[derive(Clone)]
struct IngestState {
    sink: EventSink,
    default_environment: Arc<String>,
    registry: Arc<garmr_core::SharedCollectors>,
    auditor: IngestAuditor,
    seq: Option<Arc<dyn IngestSeqObserver>>,
    /// See [`MAX_CONCURRENT_REQUESTS`].
    slots: Arc<Semaphore>,
    slot_timeout: Duration,
}

/// Requests being received or persisted at once. Each can hold a body of
/// [`native::MAX_BODY_BYTES`] and the events decoded from it, so this is what bounds
/// the memory ingest can take. One waiting for its slot has sent headers only.
const MAX_CONCURRENT_REQUESTS: usize = 64;

/// How long a request waits for its slot before the sender is told to come back.
const SLOT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the body may take to arrive. There is no limit on what follows, which is
/// the wait for the batch to be on disk: answering "failed" for a batch that is
/// committed a moment later makes the sender deliver it twice.
const BODY_TIMEOUT: Duration = Duration::from_secs(60);

/// Extract a `Bearer <token>` from the Authorization header.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.trim())
}

/// Who is delivering this request? Shared by every HTTP receiver, so a new one
/// cannot be authenticated differently.
///
/// `Ok(None)` means no collectors were configured at startup (default-off).
/// Keyed off the startup `enabled` bit, NEVER off the current registry's
/// emptiness: a hot reload that produced an empty registry must read as "reject
/// everyone" (an outage, loudly), not as "auth off" (an open door).
// The `Err` is the finished refusal, built only on the failure path.
#[allow(clippy::result_large_err)]
fn authenticate(
    collectors: &garmr_core::SharedCollectors,
    auditor: &IngestAuditor,
    headers: &HeaderMap,
) -> std::result::Result<Option<garmr_core::Collector>, Response> {
    if !collectors.enabled() {
        return Ok(None);
    }
    let registry = collectors.get();
    match bearer(headers).and_then(|t| registry.resolve(t).cloned()) {
        Some(c) => Ok(Some(c)),
        None => {
            auditor.record_denied(None);
            Err((
                StatusCode::UNAUTHORIZED,
                "collector authentication required",
            )
                .into_response())
        }
    }
}

/// Source binding: a collector may only assert its bound `source`s. A forbidden
/// source fails the whole batch closed (a forged source never lands). Returns the
/// collector id to stamp on the batch.
#[allow(clippy::result_large_err)]
fn bind_sources(
    auditor: &IngestAuditor,
    collector: Option<&garmr_core::Collector>,
    events: &[Event],
) -> std::result::Result<Option<String>, Response> {
    let Some(c) = collector else {
        return Ok(None);
    };
    if let Some(bad) = events.iter().find(|e| !c.may_assert(&e.source)) {
        auditor.record_source_denied(&c.id, &bad.source);
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "collector '{}' may not assert source '{}'",
                c.id, bad.source
            ),
        )
            .into_response());
    }
    Ok(Some(c.id.clone()))
}

/// Parse the Phase-12 sequence headers into `(epoch, seq)`. Returns `None` unless
/// `X-Garmr-Seq` is a valid `u64`; `X-Garmr-Epoch` defaults to 0 when absent
/// (a collector that never restarts uses a single epoch).
fn seq_headers(headers: &HeaderMap) -> Option<(u64, u64)> {
    let seq = headers
        .get("x-garmr-seq")?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let epoch = headers
        .get("x-garmr-epoch")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Some((epoch, seq))
}

/// Run the native canonical ingest receiver until the process ends.
///
/// Serves `POST /ingest/v1/events` — a JSON array of canonical events, or, when
/// the request is `application/x-ndjson`, newline-delimited JSON. Acknowledges
/// only after the batch is durably persisted (`200` with `{"accepted": n}`),
/// returning `5xx` so the sender retries. This is garmr's vendor-neutral primary
/// ingest path; no Loki, protobuf, or snappy is involved.
///
/// When `registry` is non-empty (Phase 12 binding on), every POST must present a
/// valid `Bearer` collector token; the authenticated collector id is stamped on
/// the batch and a collector may only assert its bound `source`s. An EMPTY
/// registry is default-off — byte-identical to before.
pub async fn run_ingest(
    bind: &str,
    sink: EventSink,
    default_environment: String,
    registry: Arc<garmr_core::SharedCollectors>,
    auditor: IngestAuditor,
    seq: Option<Arc<dyn IngestSeqObserver>>,
) -> Result<()> {
    run_ingest_tls(
        bind,
        sink,
        default_environment,
        registry,
        auditor,
        seq,
        None,
    )
    .await
}

/// [`run_ingest`] over HTTPS only, when `tls` is given.
pub async fn run_ingest_tls(
    bind: &str,
    sink: EventSink,
    default_environment: String,
    registry: Arc<garmr_core::SharedCollectors>,
    auditor: IngestAuditor,
    seq: Option<Arc<dyn IngestSeqObserver>>,
    tls: Option<Arc<Tls>>,
) -> Result<()> {
    let state = IngestState {
        sink,
        default_environment: Arc::new(default_environment),
        registry,
        auditor,
        seq,
        slots: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
        slot_timeout: SLOT_TIMEOUT,
    };
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::Ingest(e.to_string()))?;
    tracing::info!(%bind, tls = tls.is_some(), "native ingest receiver listening (/ingest/v1/events)");
    match crate::http::serve(listener, router(state), tls).await {}
}

fn router(state: IngestState) -> Router {
    Router::new()
        // Cap the native ingest body at MAX_BODY_BYTES (overrides axum's ~2 MiB
        // default) so an oversized payload is rejected at the transport layer,
        // before it is buffered/parsed. `decode_events` re-checks the same bound
        // as a transport-independent backstop.
        .route(
            "/ingest/v1/events",
            post(ingest_events)
                .layer::<_, Infallible>(middleware::from_fn_with_state(state.clone(), admit))
                .layer(DefaultBodyLimit::max(native::MAX_BODY_BYTES)),
        )
        .route("/health/live", get(|| async { StatusCode::OK }))
        .route("/ready", get(|| async { "ready" }))
        .with_state(state)
}

/// Runs before [`ingest_events`] and before the body is read: a request without a valid
/// token, or one there is no room for, is answered from its headers alone. The handler
/// takes `Bytes`, so by the time its own check ran a stranger had already been given
/// eight megabytes of memory.
///
/// The handler still resolves the token. An upload takes up to [`BODY_TIMEOUT`], and a
/// token revoked in that time must not land its batch.
async fn admit(State(st): State<IngestState>, req: Request, next: Next) -> Response {
    if let Err(denied) = authenticate(&st.registry, &st.auditor, req.headers()) {
        return denied;
    }
    // The limit on the body applies while it is read. A sender that says up front that it
    // is over need not send eight megabytes to hear so.
    let announced = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if announced.is_some_and(|n| n > native::MAX_BODY_BYTES as u64) {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("the body exceeds {} bytes", native::MAX_BODY_BYTES),
        )
            .into_response();
    }
    let Ok(Ok(slot)) =
        tokio::time::timeout(st.slot_timeout, st.slots.clone().acquire_owned()).await
    else {
        garmr_core::metrics::registry()
            .ingest_nacked_total
            .inc(&[("path", "overload")]);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "too many ingest requests in flight",
        )
            .into_response();
    };
    let (parts, body) = req.into_parts();
    let upload = Request::from_parts(parts.clone(), body);
    let body = match tokio::time::timeout(BODY_TIMEOUT, Bytes::from_request(upload, &())).await {
        Ok(Ok(body)) => body,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                "the request body took too long to arrive",
            )
                .into_response()
        }
    };
    // On a task of its own, which a client that hangs up does not cancel. Its batch is
    // in the pipeline by then and goes on taking memory; were the slot given back at
    // the hang-up, sending and hanging up in a loop would get past the limit.
    tokio::spawn(async move {
        let _slot = slot;
        next.run(Request::from_parts(parts, Body::from(body))).await
    })
    .await
    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn ingest_events(
    State(st): State<IngestState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // FIX#5: authenticate BEFORE decoding — an unauthenticated request is rejected
    // without parsing (no parser-error leak) and its audit is rate-limited.
    let collector = match authenticate(&st.registry, &st.auditor, &headers) {
        Ok(c) => c,
        Err(denied) => return denied,
    };

    let ndjson = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("ndjson"))
        .unwrap_or(false);

    // `?format=<adapter>` names the shape of a foreign body; absent → canonical.
    let format = native::format_param(query.as_deref());
    let events = match native::decode_with_format(&body, format, ndjson, &st.default_environment) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "rejected native ingest");
            return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
        }
    };
    if events.is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }

    let collector_id = match bind_sources(&st.auditor, collector.as_ref(), &events) {
        Ok(id) => id,
        Err(denied) => return denied,
    };

    // Phase 12 sequence mark: only for an AUTHENTICATED collector (FIX#4) that
    // presents `X-Garmr-Seq`. Observed AFTER durable persistence below, so a
    // NACK+retry reads as a Replay, never a false Gap.
    let seq_mark = collector_id
        .as_ref()
        .and_then(|cid| seq_headers(&headers).map(|(epoch, seq)| (cid.clone(), epoch, seq)));

    // ACK after persistence: wait for the pipeline to report the batch durably
    // appended before returning 200. Any failure (pipeline gone, append error)
    // returns 5xx so the sender retries — at-least-once delivery.
    let accepted = events.len();
    let path = if ndjson { "ndjson" } else { "native" };
    let m = garmr_core::metrics::registry();
    m.ingest_received_total
        .add(&[("path", path)], accepted as u64);
    // The channel's own depth at this instant is the honest congestion signal —
    // sampled here on the hot path for the cost of a load, never tracked
    // per-message.
    m.pipeline_channel_depth.set(
        &[("channel", "ingest")],
        st.sink.max_capacity().saturating_sub(st.sink.capacity()) as f64,
    );
    let commit_started = std::time::Instant::now();
    let (ack, done) = oneshot::channel();
    if st
        .sink
        .send(IngestBatch {
            events,
            ack: Some(ack),
            collector_id,
        })
        .await
        .is_err()
    {
        m.ingest_nacked_total.inc(&[("path", path)]);
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let persisted = done.await;
    m.ingest_commit_seconds
        .observe(commit_started.elapsed().as_secs_f64());
    match &persisted {
        Ok(Ok(())) => m
            .ingest_committed_total
            .add(&[("path", path)], accepted as u64),
        _ => m.ingest_nacked_total.inc(&[("path", path)]),
    }
    if let Ok(Ok(())) = &persisted {
        // Durable: record the sequence observation (gap/replay detection).
        if let (Some(obs), Some((cid, epoch, seq))) = (&st.seq, &seq_mark) {
            obs.observe(cid, *epoch, *seq);
        }
    }
    match persisted {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(serde_json::json!({ "accepted": accepted })),
        )
            .into_response(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "native ingest not persisted");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(feature = "loki-compat")]
#[derive(Clone)]
struct LokiState {
    sink: EventSink,
    default_environment: Arc<String>,
    registry: Arc<garmr_core::SharedCollectors>,
    auditor: IngestAuditor,
}

/// Run the Loki push receiver until the process ends. Compiled only under the
/// `loki-compat` feature — Loki is not part of the default build.
///
/// It takes the same collector registry as [`run_ingest`] and holds a shipper to
/// it in the same way: with collectors configured, every push needs a valid
/// `Bearer` token and may only assert the collector's bound `source`s.
#[cfg(feature = "loki-compat")]
pub async fn run_loki(
    bind: &str,
    sink: EventSink,
    default_environment: String,
    registry: Arc<garmr_core::SharedCollectors>,
    auditor: IngestAuditor,
) -> Result<()> {
    let state = LokiState {
        sink,
        default_environment: Arc::new(default_environment),
        registry,
        auditor,
    };
    let app = Router::new()
        .route("/loki/api/v1/push", post(push))
        .route("/ready", get(|| async { "ready" }))
        .with_state(state);
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::Ingest(e.to_string()))?;
    tracing::info!(%bind, "loki push receiver listening");
    axum::serve(listener, app)
        .await
        .map_err(|e| Error::Ingest(e.to_string()))
}

#[cfg(feature = "loki-compat")]
async fn push(State(st): State<LokiState>, headers: HeaderMap, body: Bytes) -> Response {
    // Before decoding, for the same reason as the native endpoint.
    let collector = match authenticate(&st.registry, &st.auditor, &headers) {
        Ok(c) => c,
        Err(denied) => return denied,
    };

    let is_json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("json"))
        .unwrap_or(false);

    let decoded = if is_json {
        loki::decode_json(&body, &st.default_environment)
    } else {
        loki::decode_protobuf(&body, &st.default_environment)
    };
    let events = match decoded {
        Ok(events) if events.is_empty() => return StatusCode::NO_CONTENT.into_response(),
        Ok(events) => events,
        Err(e) => {
            tracing::warn!(error = %e, "rejected loki push");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    // On the source each EVENT ends up with, not on the stream label: an adapter
    // sets its own (`postgres-csvlog` lines become `pgaudit` or `postgres`).
    let collector_id = match bind_sources(&st.auditor, collector.as_ref(), &events) {
        Ok(id) => id,
        Err(denied) => return denied,
    };

    // ACK after persistence: wait for the pipeline to report the batch durably
    // appended before returning 204. Any failure (pipeline gone, append error)
    // returns 5xx so the shipper retries — the at-least-once contract of the Loki
    // push protocol.
    let (ack, done) = oneshot::channel();
    if st
        .sink
        .send(IngestBatch {
            events,
            ack: Some(ack),
            collector_id,
        })
        .await
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match done.await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "loki push not persisted");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn start(slots: usize) -> (std::net::SocketAddr, mpsc::Receiver<IngestBatch>) {
        let mut registry = garmr_core::CollectorRegistry::new();
        registry
            .add_json(r#"[{"token":"let-me-in","id":"edge","sources":["app"]}]"#)
            .unwrap();
        let (sink, rx) = mpsc::channel(16);
        let app = router(IngestState {
            sink,
            default_environment: Arc::new("test".into()),
            registry: garmr_core::SharedCollectors::new(registry),
            auditor: IngestAuditor::noop(),
            seq: None,
            slots: Arc::new(Semaphore::new(slots)),
            slot_timeout: Duration::from_millis(50),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::http::serve(listener, app, None));
        (addr, rx)
    }

    /// Send `head` and the start of a body that never ends; return the status line.
    async fn status_of(addr: std::net::SocketAddr, head: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!("POST /ingest/v1/events HTTP/1.1\r\nhost: x\r\n{head}\r\n[").as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .expect("an answer without waiting for the body")
            .unwrap();
        String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    #[tokio::test]
    async fn a_stranger_is_refused_before_the_body_is_read() {
        // The body is announced and never sent, so an answer can only have come from
        // the headers.
        let (addr, _rx) = start(4).await;
        let status = status_of(addr, "content-length: 8000000\r\n").await;
        assert!(status.contains("401"), "{status}");
        let status = status_of(
            addr,
            "authorization: Bearer wrong\r\ncontent-length: 8000000\r\n",
        )
        .await;
        assert!(status.contains("401"), "{status}");
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_refused_by_its_announced_length() {
        let (addr, _rx) = start(4).await;
        let status = status_of(
            addr,
            "authorization: Bearer let-me-in\r\ncontent-length: 9000000\r\n",
        )
        .await;
        assert!(status.contains("413"), "{status}");
    }

    #[tokio::test]
    async fn with_every_slot_taken_the_sender_is_told_to_come_back() {
        let (addr, _rx) = start(0).await;
        let status = status_of(
            addr,
            "authorization: Bearer let-me-in\r\ncontent-length: 10\r\n",
        )
        .await;
        assert!(status.contains("503"), "{status}");
    }

    #[tokio::test]
    async fn a_batch_still_gets_through_and_is_answered_after_it_is_stored() {
        let (addr, mut rx) = start(1).await;
        // Twice: the one slot has to come back.
        for _ in 0..2 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let body = r#"[{"message":"hello","source":"app"}]"#;
            s.write_all(
                format!(
                    "POST /ingest/v1/events HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\
                     authorization: Bearer let-me-in\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let batch = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batch.events[0].message, "hello");
            assert_eq!(batch.collector_id.as_deref(), Some("edge"));
            batch.ack.unwrap().send(Ok(())).unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).await.unwrap();
            assert!(answer.contains("200 OK"), "{answer}");
        }
    }
}
