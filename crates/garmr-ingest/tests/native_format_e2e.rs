// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! `POST /ingest/v1/events?format=…` over a real socket: naming a format must
//! change how the body is read, and nothing about who may send it.

use garmr_core::{CollectorRegistry, Event, SharedCollectors};
use garmr_ingest::{IngestAuditor, IngestBatch};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

struct Server {
    addr: String,
    batches: mpsc::Receiver<IngestBatch>,
}

async fn serve(collectors: &str) -> Server {
    let addr = {
        // `run_ingest` takes an address, not a listener: find a free one.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().to_string()
    };
    let mut registry = CollectorRegistry::new();
    registry.add_json(collectors).expect("collectors parse");
    let (tx, batches) = mpsc::channel(8);
    let bind = addr.clone();
    tokio::spawn(async move {
        garmr_ingest::run_ingest(
            &bind,
            tx,
            "prod".into(),
            SharedCollectors::new(registry),
            IngestAuditor::noop(),
            None,
        )
        .await
        .unwrap();
    });
    for _ in 0..200 {
        if TcpStream::connect(&addr).await.is_ok() {
            return Server { addr, batches };
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the receiver never listened on {addr}");
}

impl Server {
    /// POST `body`; returns the status and the events that reached the pipeline.
    async fn post(&mut self, query: &str, token: Option<&str>, body: &str) -> (u16, Vec<Event>) {
        let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
        let request = format!(
            "POST /ingest/v1/events{query} HTTP/1.1\r\nHost: garmr\r\nConnection: close\r\n\
             Content-Type: application/json\r\n{auth}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(&self.addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        let read = stream.read_to_string(&mut response);
        // The receiver answers only once the batch is stored, so play the store.
        let pipeline = async {
            match self.batches.recv().await {
                Some(b) => {
                    let _ = b.ack.expect("HTTP batches ask for an ack").send(Ok(()));
                    b.events
                }
                None => vec![],
            }
        };
        tokio::pin!(read, pipeline);
        let events = tokio::select! {
            r = &mut read => { r.unwrap(); vec![] }
            events = &mut pipeline => { read.await.unwrap(); events }
        };
        let status = response.split(' ').nth(1).expect("a status line");
        (status.parse().unwrap(), events)
    }
}

const M365: &str = r#"[{"CreationTime":"2026-01-02T10:00:00","Operation":"New-InboxRule","Workload":"Exchange","UserId":"anna@contoso.com","ResultStatus":"True","Parameters":[{"Name":"ForwardTo","Value":"eve@evil.example"}]}]"#;
const CANONICAL: &str = r#"[{"message":"hello","source":"app"}]"#;

#[tokio::test]
async fn a_named_format_is_decoded_by_its_adapter() {
    let mut s = serve("").await;
    let (status, events) = s.post("?format=m365", None, M365).await;
    assert_eq!(status, 200);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].source, "m365");
    assert_eq!(events[0].field("user"), Some("anna@contoso.com"));

    // Without a format the endpoint still takes canonical events, and only those.
    let (status, events) = s.post("", None, CANONICAL).await;
    assert_eq!((status, events.len()), (200, 1));
    assert_eq!(events[0].source, "app");
    assert_eq!(s.post("", None, M365).await.0, 400);
}

#[tokio::test]
async fn an_unknown_format_is_refused_not_stored_as_something_else() {
    let mut s = serve("").await;
    let (status, events) = s.post("?format=m356", None, M365).await;
    assert_eq!((status, events.len()), (400, 0));
}

#[tokio::test]
async fn a_format_opens_no_door_the_token_does_not() {
    let mut s = serve(
        r#"[{"id":"mail","token":"mail-mail-mail-mail","sources":["m365"]},
            {"id":"fw","token":"fw-fw-fw-fw-fw-fw","sources":["fortigate"]}]"#,
    )
    .await;
    // No token: refused before the body or the format is looked at, so neither
    // can be probed from outside.
    assert_eq!(s.post("?format=m365", None, "garbage").await.0, 401);
    assert_eq!(s.post("?format=nonsense", None, M365).await.0, 401);
    // The firewall's token cannot write mail audit records.
    let (status, events) = s
        .post("?format=m365", Some("fw-fw-fw-fw-fw-fw"), M365)
        .await;
    assert_eq!((status, events.len()), (403, 0));
    let (status, events) = s
        .post("?format=m365", Some("mail-mail-mail-mail"), M365)
        .await;
    assert_eq!((status, events.len()), (200, 1));
}
