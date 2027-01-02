// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The syslog listeners: UDP, TCP and TLS (RFC 5425).
//!
//! A syslog sender is a device nobody can fix: it sends Latin-1, forgets its own
//! name, never says hello and is believed on its word. So nothing one connection does
//! may cost more than that connection. Message length, connection count and silence
//! are all bounded, a bad byte is replaced instead of ending the stream, and the
//! listener outlives every error `accept` and `recv` can give.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use garmr_core::{metrics, Error, Event, IngestConfig, IpList, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::server::{DenyLimiter, EventSink, IngestBatch};
use crate::syslog;
use crate::tls::Tls;

/// An octet count above this is not a message length; the stream is out of step and
/// skipping that far would swallow everything the device says for a long time.
const MAX_OCTET_COUNT: usize = 16 * 1024 * 1024;

/// The shortest limit a configuration may set: RFC 5425 requires a receiver to take
/// 2048 octets.
const MIN_LINE_BYTES: usize = 2048;

/// What the three listeners share.
#[derive(Clone)]
pub struct SyslogOptions {
    environment: Arc<str>,
    allow: Arc<IpList>,
    max_line: usize,
    max_connections: usize,
    idle: Duration,
}

impl SyslogOptions {
    /// Take the syslog settings out of `[ingest]`. An `syslog_allow` entry that is
    /// not an address or a network is an error.
    pub fn from_config(cfg: &IngestConfig) -> Result<Self> {
        Ok(Self {
            environment: cfg.default_environment.as_str().into(),
            allow: Arc::new(
                IpList::parse(&cfg.syslog_allow)
                    .map_err(|e| Error::Config(format!("ingest.syslog_allow: {e}")))?,
            ),
            max_line: cfg.syslog_max_line_bytes.max(MIN_LINE_BYTES),
            max_connections: cfg.syslog_max_connections.max(1),
            idle: Duration::from_secs(cfg.syslog_idle_timeout_secs.max(1)),
        })
    }

    fn allows(&self, peer: IpAddr) -> bool {
        self.allow.is_empty() || self.allow.contains(peer)
    }
}

/// The counters of one listener, and a warning per reason at most once a minute.
/// Every one of these events is something a stranger can cause at will.
struct Tally {
    transport: &'static str,
    denied: DenyLimiter,
    full: DenyLimiter,
    handshake: DenyLimiter,
    framing: DenyLimiter,
}

impl Tally {
    fn new(transport: &'static str) -> Self {
        Self {
            transport,
            denied: DenyLimiter::new(60),
            full: DenyLimiter::new(60),
            handshake: DenyLimiter::new(60),
            framing: DenyLimiter::new(60),
        }
    }

    fn received(&self, n: usize) {
        metrics::registry()
            .syslog_received_total
            .add(&[("transport", self.transport)], n as u64);
    }

    fn dropped(&self, reason: &'static str) {
        metrics::registry()
            .syslog_dropped_total
            .inc(&[("transport", self.transport), ("reason", reason)]);
    }

    fn truncated(&self, n: usize) {
        metrics::registry()
            .syslog_truncated_total
            .add(&[("transport", self.transport)], n as u64);
    }

    fn closed(&self, reason: &'static str) {
        metrics::registry()
            .syslog_connections_closed_total
            .inc(&[("transport", self.transport), ("reason", reason)]);
    }

    fn warn_denied(&self, peer: IpAddr) {
        if let Some(count) = self.denied.bump() {
            tracing::warn!(transport = self.transport, %peer, count, "syslog refused: the sender is not in ingest.syslog_allow");
        }
    }
}

fn host_of(peer: SocketAddr) -> IpAddr {
    peer.ip().to_canonical()
}

/// Run a syslog UDP listener. Returns when the pipeline is gone.
pub async fn run_syslog_udp(bind: &str, sink: EventSink, opts: SyslogOptions) -> Result<()> {
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| Error::Ingest(format!("syslog UDP bind {bind}: {e}")))?;
    tracing::info!(%bind, "syslog UDP listener bound");
    serve_udp(sock, sink, opts).await;
    Ok(())
}

async fn serve_udp(sock: UdpSocket, sink: EventSink, opts: SyslogOptions) {
    let tally = Tally::new("udp");
    // The largest datagram there is, so nothing is cut by the buffer itself.
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(got) => got,
            Err(e) => {
                tracing::error!(error = %e, "syslog UDP receive failed; retrying in a second");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let peer = host_of(peer);
        if !opts.allows(peer) {
            tally.dropped("not_allowed");
            tally.warn_denied(peer);
            continue;
        }
        let mut events = Vec::new();
        for line in buf[..n].split(|b| *b == b'\n') {
            let (line, cut) = clip(line, opts.max_line);
            tally.truncated(usize::from(cut));
            events.extend(parse(line, &opts.environment, peer));
        }
        if events.is_empty() {
            continue;
        }
        tally.received(events.len());
        // While the pipeline is behind, this waits and the kernel drops datagrams on
        // its own. Those are in `netstat -su`, not in garmr's counters.
        if sink
            .send(IngestBatch::fire_and_forget(events))
            .await
            .is_err()
        {
            return;
        }
    }
}

/// Run a syslog TCP listener. Returns when the pipeline is gone.
pub async fn run_syslog_tcp(bind: &str, sink: EventSink, opts: SyslogOptions) -> Result<()> {
    let listener = bind_stream(bind, "TCP").await?;
    serve_stream(listener, sink, opts, None).await;
    Ok(())
}

/// Run a syslog-over-TLS listener (RFC 5425). Returns when the pipeline is gone.
pub async fn run_syslog_tls(
    bind: &str,
    sink: EventSink,
    opts: SyslogOptions,
    tls: Arc<Tls>,
) -> Result<()> {
    let listener = bind_stream(bind, "TLS").await?;
    serve_stream(listener, sink, opts, Some(tls)).await;
    Ok(())
}

async fn bind_stream(bind: &str, what: &str) -> Result<TcpListener> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| Error::Ingest(format!("syslog {what} bind {bind}: {e}")))?;
    tracing::info!(%bind, "syslog {what} listener bound");
    Ok(listener)
}

async fn serve_stream(
    listener: TcpListener,
    sink: EventSink,
    opts: SyslogOptions,
    tls: Option<Arc<Tls>>,
) {
    let tally = Arc::new(Tally::new(if tls.is_some() { "tls" } else { "tcp" }));
    let slots = Arc::new(Slots::new(opts.max_connections));
    loop {
        let (stream, peer) = tokio::select! {
            accepted = crate::http::accept(&listener) => accepted,
            () = sink.closed() => return,
        };
        let peer = host_of(peer);
        if !opts.allows(peer) {
            tally.closed("not_allowed");
            tally.warn_denied(peer);
            continue;
        }
        // Closed at once rather than left waiting: the sender then knows, and a
        // device that is allowed in is not queued behind one that is not served.
        let Some(slot) = Slots::take(&slots, peer) else {
            tally.closed("too_many_connections");
            if let Some(count) = tally.full.bump() {
                tracing::warn!(transport = tally.transport, %peer, count, "syslog connection refused: ingest.syslog_max_connections is reached, or half of it by this address");
            }
            continue;
        };
        let (sink, opts, tls, tally) = (sink.clone(), opts.clone(), tls.clone(), tally.clone());
        tokio::spawn(async move {
            let _slot = slot;
            match tls {
                None => read_stream(stream, peer, &sink, &opts, &tally).await,
                Some(tls) => match tls.accept(stream).await {
                    Ok(stream) => read_stream(stream, peer, &sink, &opts, &tally).await,
                    Err(e) => {
                        tally.closed("tls_handshake");
                        if let Some(count) = tally.handshake.bump() {
                            tracing::warn!(%peer, count, error = %e, "syslog TLS handshake failed");
                        }
                    }
                },
            }
        });
    }
}

/// Read one connection until it ends, goes silent or loses its framing.
async fn read_stream<S: AsyncRead + Unpin>(
    mut stream: S,
    peer: IpAddr,
    sink: &EventSink,
    opts: &SyslogOptions,
    tally: &Tally,
) {
    let mut frames = Frames::new(opts.max_line);
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let (ended, lost) = match tokio::time::timeout(opts.idle, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => (true, false),
            Ok(Ok(n)) => (false, frames.push(&buf[..n]).is_err()),
            Err(_) => {
                tally.closed("idle");
                (true, false)
            }
        };
        if ended {
            // A sender that closes without a final newline still said something.
            frames.finish();
        }
        tally.truncated(std::mem::take(&mut frames.truncated));
        let events: Vec<Event> = frames
            .done
            .drain(..)
            .filter_map(|f| parse(&f, &opts.environment, peer))
            .collect();
        if !events.is_empty() {
            tally.received(events.len());
            // A full pipeline stops the reading here, and TCP stops the sender.
            if sink
                .send(IngestBatch::fire_and_forget(events))
                .await
                .is_err()
            {
                return;
            }
        }
        if lost {
            tally.closed("framing");
            if let Some(count) = tally.framing.bump() {
                tracing::warn!(transport = tally.transport, %peer, count, "syslog connection closed: an octet count that cannot be a message length");
            }
        }
        if ended || lost {
            return;
        }
    }
}

/// One frame as an event, or nothing for an empty one. Invalid UTF-8 is replaced: a
/// Latin-1 device loses its accents, not its log.
fn parse(frame: &[u8], environment: &str, peer: IpAddr) -> Option<Event> {
    let text = String::from_utf8_lossy(frame);
    let text = text.trim_matches(['\r', '\n', '\0']);
    (!text.trim().is_empty()).then(|| syslog::parse_line_from(text, environment, Some(peer)))
}

fn clip(line: &[u8], max: usize) -> (&[u8], bool) {
    if line.len() > max {
        (&line[..max], true)
    } else {
        (line, false)
    }
}

/// Splits a byte stream into messages, in both framings of RFC 6587: `LEN SP MSG`
/// (octet counting, what RFC 5425 prescribes) and newline-terminated. Which one is
/// decided per message, as relays mix them on one connection.
struct Frames {
    max: usize,
    state: State,
    /// Complete messages, ready to be taken.
    done: Vec<Vec<u8>>,
    /// How many of them were cut at `max`.
    truncated: usize,
}

enum State {
    /// At the start of a message, holding the bytes that may be an octet count.
    Start(Vec<u8>),
    /// In a newline-terminated message.
    Line(Vec<u8>, Cut),
    /// In a counted message, with this many octets to go.
    Counted(Vec<u8>, usize, Cut),
}

/// Whether the message has lost its tail.
type Cut = bool;

/// The octet count is beyond [`MAX_OCTET_COUNT`].
#[derive(Debug)]
struct LostFraming;

impl Frames {
    fn new(max: usize) -> Self {
        Self {
            max,
            state: State::Start(Vec::new()),
            done: Vec::new(),
            truncated: 0,
        }
    }

    fn push(&mut self, mut data: &[u8]) -> std::result::Result<(), LostFraming> {
        while !data.is_empty() {
            match &mut self.state {
                State::Start(head) => {
                    let b = data[0];
                    data = &data[1..];
                    head.push(b);
                    match octet_count(head) {
                        // Blank lines and the newline some senders put after a counted
                        // message.
                        Count::No if matches!(head[..], [b'\n' | b'\r']) => head.clear(),
                        Count::No => {
                            // Back through the line state, as the byte that settled it
                            // may be the newline that ends the message.
                            let head = std::mem::take(head);
                            self.state = State::Line(Vec::new(), false);
                            self.push(&head)?;
                        }
                        Count::Maybe => {}
                        Count::Yes(n) if n > MAX_OCTET_COUNT => return Err(LostFraming),
                        // The count covers the `<` that settled it.
                        Count::Yes(n) => {
                            self.state = State::Counted(vec![b'<'], n - 1, false);
                            self.end_counted();
                        }
                    }
                }
                State::Line(msg, cut) => {
                    let end = data.iter().position(|b| *b == b'\n');
                    let part = &data[..end.unwrap_or(data.len())];
                    data = &data[end.map_or(data.len(), |e| e + 1)..];
                    *cut |= append(msg, part, self.max);
                    if end.is_some() {
                        self.emit();
                    }
                }
                State::Counted(msg, left, cut) => {
                    let part = &data[..data.len().min(*left)];
                    data = &data[part.len()..];
                    *left -= part.len();
                    *cut |= append(msg, part, self.max);
                    self.end_counted();
                }
            }
        }
        Ok(())
    }

    /// The stream has ended; what is left is the last message.
    fn finish(&mut self) {
        if let State::Start(head) = &mut self.state {
            self.state = State::Line(std::mem::take(head), false);
        }
        self.emit();
    }

    fn end_counted(&mut self) {
        if matches!(self.state, State::Counted(_, 0, _)) {
            self.emit();
        }
    }

    fn emit(&mut self) {
        let state = std::mem::replace(&mut self.state, State::Start(Vec::new()));
        if let State::Line(msg, cut) | State::Counted(msg, _, cut) = state {
            self.truncated += usize::from(cut);
            if !msg.is_empty() {
                self.done.push(msg);
            }
        }
    }
}

/// Append as much of `part` as fits below `max`. Returns whether some did not.
fn append(msg: &mut Vec<u8>, part: &[u8], max: usize) -> Cut {
    let (part, cut) = clip(part, max.saturating_sub(msg.len()));
    msg.extend_from_slice(part);
    cut
}

enum Count {
    No,
    Maybe,
    Yes(usize),
}

/// Is `head` the start of an octet-counted message? RFC 6587 tells the framings apart
/// by the first digit alone, and a device that leaves out the priority and starts its
/// line with a date then has the year taken for a length. Every counted message
/// begins with `<`, so that is checked too.
fn octet_count(head: &[u8]) -> Count {
    let digits = head.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 9 || head[0] == b'0' {
        return Count::No;
    }
    match head[digits..] {
        [] | [b' '] => Count::Maybe,
        [b' ', b'<'] => std::str::from_utf8(&head[..digits])
            .ok()
            .and_then(|s| s.parse().ok())
            .map_or(Count::No, Count::Yes),
        _ => Count::No,
    }
}

/// Connection slots, with a share per address. Without the share one device — or one
/// attacker — takes every slot and all other devices go silent.
struct Slots {
    max: usize,
    held: Mutex<HashMap<IpAddr, usize>>,
}

struct Slot {
    slots: Arc<Slots>,
    peer: IpAddr,
}

impl Slots {
    fn new(max: usize) -> Self {
        Self {
            max,
            held: Mutex::new(HashMap::new()),
        }
    }

    fn take(slots: &Arc<Self>, peer: IpAddr) -> Option<Slot> {
        let mut held = slots.held.lock().unwrap_or_else(|e| e.into_inner());
        let mine = held.get(&peer).copied().unwrap_or(0);
        if held.values().sum::<usize>() >= slots.max || mine >= slots.max.div_ceil(2) {
            return None;
        }
        held.insert(peer, mine + 1);
        Some(Slot {
            slots: slots.clone(),
            peer,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.slots.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = held.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;

    /// Feed `data` in pieces of `step` bytes and return what came out.
    fn frames(data: &[u8], step: usize, max: usize) -> (Vec<String>, usize) {
        let mut f = Frames::new(max);
        for c in data.chunks(step) {
            f.push(c).unwrap();
        }
        f.finish();
        let got = f
            .done
            .iter()
            .map(|m| String::from_utf8_lossy(m).into_owned())
            .collect();
        (got, f.truncated)
    }

    #[test]
    fn both_framings_come_apart_wherever_the_reads_fall() {
        let data =
            b"<13>one\n\n8 <13>t\nwo<13>three\n10 <13>fourrr\n2026-10-01 no priority\n<13>last";
        let want = [
            "<13>one",
            "<13>t\nwo", // a counted message keeps its newline
            "<13>three",
            "<13>fourrr",
            "2026-10-01 no priority", // a date is not an octet count
            "<13>last",               // no newline before the close
        ];
        // TCP cuts where it likes; a boundary inside the count, or between the count
        // and the message, is where a splitter written for whole reads fails.
        for step in 1..data.len() {
            assert_eq!(frames(data, step, 1000).0, want, "reads of {step} bytes");
        }
    }

    #[test]
    fn an_over_long_message_is_cut_and_the_next_one_is_intact() {
        let long = "x".repeat(50);
        for data in [
            format!("<13>{long}\n<13>next\n"),
            format!("54 <13>{long}8 <13>next"),
        ] {
            for step in [1, 7, 1000] {
                let (got, truncated) = frames(data.as_bytes(), step, 10);
                assert_eq!(got, ["<13>xxxxxx", "<13>next"]);
                assert_eq!(truncated, 1);
            }
        }
    }

    #[test]
    fn a_message_without_an_end_does_not_grow() {
        // The fault this replaces: `lines()` buffered until the newline came, so one
        // connection that never sent one could take all memory.
        let mut f = Frames::new(4096);
        for _ in 0..1000 {
            f.push(&[b'x'; 16 * 1024]).unwrap();
        }
        match &f.state {
            State::Line(msg, _) => assert!(msg.capacity() <= 64 * 1024, "{}", msg.capacity()),
            _ => panic!("not in a line"),
        }
    }

    #[test]
    fn an_absurd_octet_count_ends_the_connection_instead_of_swallowing_it() {
        assert!(Frames::new(100).push(b"999999999 <13>x").is_err());
    }

    #[test]
    fn one_address_gets_half_the_slots() {
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let slots = Arc::new(Slots::new(4));
        let held: Vec<_> = (0..4).filter_map(|_| Slots::take(&slots, a)).collect();
        assert_eq!(held.len(), 2);
        let other = Slots::take(&slots, b).expect("room for another device");
        drop(held);
        drop(other);
        assert!(slots.held.lock().unwrap().is_empty(), "slots leaked");
    }

    fn options(f: impl FnOnce(&mut IngestConfig)) -> SyslogOptions {
        let mut cfg = IngestConfig::default();
        f(&mut cfg);
        SyslogOptions::from_config(&cfg).unwrap()
    }

    async fn start(opts: SyslogOptions) -> (SocketAddr, mpsc::Receiver<IngestBatch>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(serve_stream(listener, tx, opts, None));
        (addr, rx)
    }

    async fn next(rx: &mut mpsc::Receiver<IngestBatch>) -> Vec<Event> {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("an event")
            .expect("the listener is running")
            .events
    }

    /// Has the server hung up?
    async fn closed(stream: &mut TcpStream) -> bool {
        let mut b = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut b)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }

    #[tokio::test]
    async fn a_latin1_byte_costs_one_character_and_not_the_connection() {
        let (addr, mut rx) = start(options(|_| {})).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        // "Värmerum" in Latin-1, from a device that gives no name for itself.
        s.write_all(b"<13>V\xe4rmerum: door open\n").await.unwrap();
        let first = next(&mut rx).await;
        assert!(first[0].message.contains("door open"), "{first:?}");
        s.write_all(b"<34>1 2026-10-01T10:00:00Z - app - - - again\n")
            .await
            .unwrap();
        let second = next(&mut rx).await;
        assert_eq!(second[0].message, "again");
        // RFC 5424's nil hostname: the address is what there is to go on.
        assert_eq!(second[0].host, "127.0.0.1");
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed_and_gives_its_slot_back() {
        let opts = options(|c| {
            c.syslog_idle_timeout_secs = 1;
            c.syslog_max_connections = 1;
        });
        let (addr, mut rx) = start(opts).await;
        let mut silent = TcpStream::connect(addr).await.unwrap();
        // Written but not ended: it must come through when the time is up.
        silent.write_all(b"<13>half a line").await.unwrap();
        let mut refused = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut refused).await, "over the cap");
        assert_eq!(next(&mut rx).await.len(), 1);
        assert!(closed(&mut silent).await, "idle");
        // The slot is free again, or the listener would be dead from here on.
        for attempt in 0.. {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let _ = s.write_all(b"<13>after\n").await;
            if let Ok(Some(b)) = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                assert!(b.events[0].message.contains("after"));
                break;
            }
            assert!(attempt < 20, "the slot was never returned");
        }
    }

    #[tokio::test]
    async fn only_listed_senders_are_heard() {
        let opts = options(|c| c.syslog_allow = vec!["192.0.2.0/24".into()]);
        let (addr, mut rx) = start(opts.clone()).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut s).await);

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, mut udp_rx) = mpsc::channel(16);
        tokio::spawn(serve_udp(server, tx, opts));
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(b"<13>forged", addr).await.unwrap();
        for rx in [&mut rx, &mut udp_rx] {
            assert!(
                tokio::time::timeout(Duration::from_millis(300), rx.recv())
                    .await
                    .is_err(),
                "a sender outside the list was heard"
            );
        }
    }

    #[test]
    fn a_bad_allow_entry_stops_the_start() {
        let cfg = IngestConfig {
            syslog_allow: vec!["10.0.0.0/99".into()],
            ..Default::default()
        };
        let err = SyslogOptions::from_config(&cfg).err().unwrap().to_string();
        assert!(err.contains("10.0.0.0/99"), "{err}");
    }
}
