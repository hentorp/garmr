// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The HTTP accept loop garmr's listeners share: what `axum::serve` does, plus TLS, a
//! cap on open connections and a limit on how long a client may take to send a request
//! head. `axum::serve` has none of the three, and without them one client that opens
//! connections and says nothing takes every file descriptor the process has — the
//! store's and the audit ledger's included.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::server::DenyLimiter;
use crate::tls::Tls;

/// Connections open at once, per listener. Past it new ones wait in the kernel's
/// backlog, which a client sees as a slow connect rather than an error. Not per
/// address: behind a reverse proxy every connection comes from the same one.
const MAX_CONNECTIONS: usize = 1024;

/// How long a client may take over a request head, and also how long a kept-alive
/// connection may sit between two requests.
const HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// HTTP/2 has no request head to wait for on an idle connection, so a peer that has
/// gone away is found by asking it.
const H2_PING_EVERY: Duration = Duration::from_secs(30);

/// Serve `app` on `listener`, over TLS when `tls` is given. Runs until it is dropped;
/// connections already open then finish on their own.
pub async fn serve(listener: TcpListener, app: Router, tls: Option<Arc<Tls>>) -> Infallible {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut http = Builder::new(TokioExecutor::new());
    http.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    http.http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(H2_PING_EVERY)
        .max_concurrent_streams(128);
    let handshakes = Arc::new(DenyLimiter::new(60));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .expect("the semaphore is never closed");
        let (stream, peer) = accept(&listener).await;
        let (http, app, tls) = (http.clone(), app.clone(), tls.clone());
        let handshakes = handshakes.clone();
        tokio::spawn(async move {
            let _slot = slot;
            match tls {
                None => connection(http, stream, app).await,
                Some(tls) => match tls.accept(stream).await {
                    Ok(stream) => connection(http, stream, app).await,
                    // At most once a minute: any port scan ends here, but so does the
                    // collector that does not trust the certificate.
                    Err(e) => {
                        if let Some(count) = handshakes.bump() {
                            tracing::warn!(%peer, count, error = %e, "TLS handshake failed");
                        }
                    }
                },
            }
        });
    }
}

async fn connection<S>(http: Builder<TokioExecutor>, stream: S, app: Router)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Err(e) = http
        .serve_connection_with_upgrades(TokioIo::new(stream), TowerToHyperService::new(app))
        .await
    {
        // A client that hung up or was too slow; nothing the operator can act on.
        tracing::debug!(error = %e, "HTTP connection ended with an error");
    }
}

/// Accept one connection, riding out errors. `accept` fails for reasons that pass —
/// the peer gave up first, or the process is out of file descriptors for a moment —
/// and ending the listener over one of them ends log collection.
pub(crate) async fn accept(
    listener: &TcpListener,
) -> (tokio::net::TcpStream, std::net::SocketAddr) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(e)
                if matches!(
                    e.kind(),
                    ConnectionAborted | ConnectionRefused | ConnectionReset
                ) => {}
            Err(e) => {
                tracing::error!(error = %e, "accepting a connection failed; retrying in a second");
                // Out of descriptors, the next call fails at once as well: without
                // the pause this is a busy loop.
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}
