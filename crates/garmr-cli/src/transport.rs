// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What `serve` decides about its log listeners before it opens any of them: load the
//! certificates, refuse a configuration that asks for TLS and cannot have it, and say
//! which listeners take logs in the clear.

use std::sync::Arc;

use anyhow::{Context, Result};
use garmr_core::Config;
use garmr_ingest::tls::{Listener, Tls};

/// The loaded TLS side of the two log listeners that can have one.
pub(crate) struct LogTls {
    pub ingest: Option<Arc<Tls>>,
    pub syslog: Option<Arc<Tls>>,
}

/// Load the certificates for every listener that will use them. Called before anything
/// else is started, so a bad certificate is the reason `serve` exits and not a line in
/// the log of a daemon that looks healthy.
pub(crate) fn load_tls(cfg: &Config) -> Result<LogTls> {
    let Some(tls) = &cfg.tls else {
        anyhow::ensure!(
            cfg.ingest.syslog_tls_bind.is_none(),
            "ingest.syslog_tls_bind is set but there is no [tls] section: give it cert_file and \
             key_file, or remove the bind"
        );
        return Ok(LogTls {
            ingest: None,
            syslog: None,
        });
    };
    check_api_tls(cfg)?;
    let load = |on: bool, listener| -> Result<Option<Arc<Tls>>> {
        on.then(|| Tls::load(tls, listener))
            .transpose()
            .context("TLS configuration")
    };
    Ok(LogTls {
        ingest: load(cfg.ingest.ingest_bind.is_some(), Listener::Ingest)?,
        syslog: load(cfg.ingest.syslog_tls_bind.is_some(), Listener::Syslog)?,
    })
}

/// The API loads its own certificate when it binds, on a task whose failure does not
/// stop the daemon. This finds the same errors while they still can.
pub(crate) fn check_api_tls(cfg: &Config) -> Result<()> {
    match &cfg.tls {
        Some(tls) if tls.api && cfg.ingest.api_bind.is_some() => {
            Tls::load(tls, Listener::Api).context("TLS configuration")?;
        }
        _ => {}
    }
    Ok(())
}

/// Warn, once each at startup, about log listeners that are open in a way the operator
/// may not have meant.
pub(crate) fn warn_open_listeners(cfg: &Config, tls: &LogTls) {
    let clear = clear_text_listeners(cfg);
    if !clear.is_empty() {
        tracing::warn!(
            listeners = %clear.join(", "),
            "logs are received UNENCRYPTED on a non-loopback address. Anyone on the network path \
             can read them, and the collector tokens with them. Configure [tls] and, for syslog, \
             ingest.syslog_tls_bind, or bind the listener to loopback behind something that \
             terminates TLS"
        );
    }
    let open = open_syslog_listeners(
        cfg,
        tls.syslog
            .as_ref()
            .is_some_and(|t| t.requires_client_cert()),
    );
    if !open.is_empty() {
        tracing::warn!(
            listeners = %open.join(", "),
            "syslog is accepted from ANY address. Syslog has no authentication, so anyone who can \
             reach the port can forge any device's log. List the senders in ingest.syslog_allow"
        );
    }
}

/// The non-loopback listeners that take logs without TLS, as `setting (address)`.
fn clear_text_listeners(cfg: &Config) -> Vec<String> {
    let i = &cfg.ingest;
    let mut listeners = Vec::new();
    if cfg.tls.is_none() {
        listeners.push(("ingest.ingest_bind", i.ingest_bind.as_deref()));
    }
    listeners.push(("ingest.syslog_bind", i.syslog_bind.as_deref()));
    // These two have no TLS of their own yet, with or without the [tls] section.
    if cfg!(feature = "loki-compat") {
        listeners.push(("ingest.loki_bind", Some(i.loki_bind.as_str())));
    }
    if cfg!(feature = "flight") {
        listeners.push(("ingest.flight_bind", i.flight_bind.as_deref()));
    }
    non_loopback(listeners)
}

/// The non-loopback syslog listeners that take a message from anyone.
fn open_syslog_listeners(cfg: &Config, tls_checks_clients: bool) -> Vec<String> {
    let i = &cfg.ingest;
    if !i.syslog_allow.is_empty() {
        return Vec::new();
    }
    let mut listeners = vec![("ingest.syslog_bind", i.syslog_bind.as_deref())];
    if !tls_checks_clients {
        listeners.push(("ingest.syslog_tls_bind", i.syslog_tls_bind.as_deref()));
    }
    non_loopback(listeners)
}

fn non_loopback(listeners: Vec<(&str, Option<&str>)>) -> Vec<String> {
    use std::net::ToSocketAddrs;
    listeners
        .into_iter()
        .filter_map(|(setting, bind)| {
            let bind = bind?;
            bind.to_socket_addrs()
                .is_ok_and(|mut a| a.any(|a| !a.ip().is_loopback()))
                .then(|| format!("{setting} ({bind})"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(ingest: &str, rest: &str) -> Config {
        toml::from_str(&format!(
            "[store]\nwarehouse_dir = \"w\"\nstate_db = \"s\"\n\
             [detect]\nrules_dir = \"r\"\n\
             [agent]\nbackend = \"anthropic\"\nmodel = \"m\"\n\
             [ingest]\nloki_bind = \"127.0.0.1:3101\"\n{ingest}\n{rest}"
        ))
        .unwrap()
    }

    const TLS: &str = "[tls]\ncert_file = \"c\"\nkey_file = \"k\"\n";

    #[test]
    fn only_listeners_that_are_reachable_and_unencrypted_are_named() {
        let open = "ingest_bind = \"0.0.0.0:3100\"\nsyslog_bind = \"0.0.0.0:5514\"";
        assert_eq!(
            clear_text_listeners(&cfg(open, "")),
            [
                "ingest.ingest_bind (0.0.0.0:3100)",
                "ingest.syslog_bind (0.0.0.0:5514)"
            ]
        );
        // [tls] covers native ingest. Plain syslog stays plain beside the TLS one, and
        // an operator who added the section may well think it does not.
        assert_eq!(
            clear_text_listeners(&cfg(open, TLS)),
            ["ingest.syslog_bind (0.0.0.0:5514)"]
        );
        let local = "ingest_bind = \"127.0.0.1:3100\"\nsyslog_bind = \"[::1]:5514\"";
        assert!(clear_text_listeners(&cfg(local, "")).is_empty());
    }

    #[test]
    fn syslog_without_a_sender_list_is_named_unless_certificates_do_the_job() {
        let both = "syslog_bind = \"0.0.0.0:5514\"\nsyslog_tls_bind = \"0.0.0.0:6514\"";
        let c = cfg(both, TLS);
        assert_eq!(open_syslog_listeners(&c, false).len(), 2);
        // Mutual TLS vouches for the TLS senders and says nothing about the others.
        assert_eq!(
            open_syslog_listeners(&c, true),
            ["ingest.syslog_bind (0.0.0.0:5514)"]
        );
        let c = cfg(&format!("{both}\nsyslog_allow = [\"10.0.0.0/8\"]"), TLS);
        assert!(open_syslog_listeners(&c, false).is_empty());
    }

    #[tokio::test]
    async fn tls_that_cannot_be_had_stops_the_start() {
        // Either of these falling back to plain text would be found out by an auditor.
        let c = cfg("syslog_tls_bind = \"127.0.0.1:6514\"", "");
        let e = load_tls(&c).err().unwrap();
        assert!(e.to_string().contains("no [tls] section"), "{e}");
        let c = cfg(
            "ingest_bind = \"127.0.0.1:3100\"",
            "[tls]\ncert_file = \"/nonexistent/c.pem\"\nkey_file = \"/nonexistent/k.pem\"\n",
        );
        let e = format!("{:#}", load_tls(&c).err().unwrap());
        assert!(e.contains("/nonexistent/c.pem"), "{e}");
    }
}
