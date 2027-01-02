// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Multi-channel alert delivery. The daemon posts a case's verdict to every
//! configured channel: Matrix (rooms), a generic outbound webhook (Slack /
//! Teams / Discord-slack / PagerDuty / ntfy / anything that accepts a JSON POST),
//! and SMTP email. The per-rule throttle + human silences (garmr-route) gate the
//! whole fan-out uniformly at the call site; a channel opens the throttle window
//! only when at least one sink actually delivered.
//!
//! Endpoints + credentials come from the environment (never the toml), matching
//! the `GARMR_MATRIX_TOKEN` convention:
//!   GARMR_WEBHOOK_URL         — enable the webhook sink (the URL is a secret).
//!   GARMR_WEBHOOK_ALL         — if set, webhook fires on every verdict, not just escalations.
//!   GARMR_SMTP_HOST/PORT      — enable the email sink (host required).
//!   GARMR_SMTP_FROM / _TO     — sender + comma-separated recipients (both required).
//!   GARMR_SMTP_USER / _PASSWORD — optional SMTP auth.
//!   GARMR_SMTP_STARTTLS       — set for STARTTLS (587); default is implicit TLS (465).
//!   GARMR_SMTP_ALL            — if set, email fires on every verdict, not just escalations.

use std::sync::Arc;

use async_trait::async_trait;
use garmr_core::{Case, Error, Result, Verdict};
use serde_json::json;

use crate::notify::{format_untriaged, format_verdict, Matrix};

/// A message about garmr itself or about the queue as a whole, not about one case.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub subject: String,
    pub body: String,
    /// Also send it to the channels that only take what is urgent.
    pub page: bool,
}

/// What a notice calls its disposition, for receivers that route on the field.
pub const NOTICE: &str = "Notice";

/// A rendered, channel-agnostic alert: a case verdict, a case nobody has judged,
/// or a [`Notice`] (which has no case, rule or host).
pub struct Notification {
    pub subject: String,
    pub body: String,
    pub escalate: bool,
    pub severity: u8,
    pub disposition: String,
    pub case_id: String,
    pub rule: String,
    pub host: String,
    pub src_ip: Option<String>,
    /// The acting register case officer (Postgres access-audit cases only), so a
    /// downstream receiver reads "case officer X looked up person Y" without
    /// parsing the body.
    pub db_user: Option<String>,
    /// The person whose record was looked up (Postgres access-audit cases only).
    pub target_person: Option<String>,
    /// Where the case opens in the console, when `[route] console_url` is set.
    pub link: Option<String>,
}

/// Build the channel-agnostic notification for a verdict. The body reuses the
/// same text Matrix posts, so every channel is consistent.
pub fn render(
    case: &Case,
    verdict: &Verdict,
    escalate: bool,
    profile: garmr_core::DomainProfileKind,
) -> Notification {
    notification(
        case,
        format!("{:?}", verdict.disposition),
        verdict.severity,
        escalate,
        format_verdict(case, verdict, profile),
    )
}

/// What a notification calls the disposition of a case no model has judged.
/// Deliberately not one of the [`garmr_core::Disposition`] names: a receiver
/// that routes on the field must be able to tell the two apart.
pub const UNTRIAGED: &str = "Untriaged";

/// The severity (0–10) an unjudged case is announced with, from the rule's own
/// level. An unknown level counts as medium: guessing low would hide it, and
/// guessing high would page on a typo.
pub fn untriaged_severity(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "critical" => 9,
        "high" => 7,
        "low" => 2,
        "informational" | "info" => 1,
        _ => 4,
    }
}

/// Build the notification for a case that reached the human queue without a
/// verdict: the LLM is off, out of budget, unreachable, or declined.
pub fn render_untriaged(
    case: &Case,
    reason: &str,
    escalate: bool,
    profile: garmr_core::DomainProfileKind,
) -> Notification {
    notification(
        case,
        UNTRIAGED.to_string(),
        untriaged_severity(&case.trigger.level),
        escalate,
        format_untriaged(case, reason, profile),
    )
}

fn notification(
    case: &Case,
    disposition: String,
    severity: u8,
    escalate: bool,
    body: String,
) -> Notification {
    Notification {
        subject: format!(
            "garmr {}[{}] {} on {}",
            if escalate {
                "\u{1F6A8} ESCALATION "
            } else {
                ""
            },
            disposition,
            case.trigger.rule_id,
            case.trigger.event.host,
        ),
        body,
        escalate,
        severity,
        disposition,
        link: None,
        case_id: case.id.clone(),
        rule: case.trigger.rule_id.clone(),
        host: case.trigger.event.host.to_string(),
        src_ip: case.trigger.event.src_ip().map(str::to_string),
        db_user: case.trigger.event.field("db_user").map(str::to_string),
        target_person: case
            .trigger
            .event
            .field("target_person")
            .map(str::to_string),
    }
}

/// One delivery channel.
#[async_trait]
pub trait AlertSink: Send + Sync {
    fn name(&self) -> &'static str;
    /// When true, this sink only fires for escalations (the "page me" channel).
    fn escalations_only(&self) -> bool;
    async fn deliver(&self, n: &Notification) -> Result<()>;
}

/// Generic outbound webhook: POSTs a JSON body carrying a Slack-compatible
/// `text` field plus garmr's structured fields, so it works with Slack, Teams,
/// Discord (slack-compat), PagerDuty Events, ntfy, or a bespoke receiver.
pub struct WebhookSink {
    client: reqwest::Client,
    url: String,
    escalations_only: bool,
}

impl WebhookSink {
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("GARMR_WEBHOOK_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        // Egress chokepoint: a denied webhook host → disabled. Only the host is
        // audited (the URL path can carry a Slack/Discord token).
        garmr_core::egress::global()
            .check(garmr_core::EgressClass::Notify, &url)
            .ok()?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            // The host is egress-checked once above; refuse redirects so a 3xx
            // can't re-POST the verdict payload to an un-checked host (invariant #1).
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        Some(Self {
            client,
            url,
            escalations_only: std::env::var_os("GARMR_WEBHOOK_ALL").is_none(),
        })
    }
}

#[async_trait]
impl AlertSink for WebhookSink {
    fn name(&self) -> &'static str {
        "webhook"
    }
    fn escalations_only(&self) -> bool {
        self.escalations_only
    }
    async fn deliver(&self, n: &Notification) -> Result<()> {
        let payload = json!({
            "text": format!("{}\n{}", n.subject, n.body),
            "subject": n.subject,
            "escalate": n.escalate,
            "severity": n.severity,
            "disposition": n.disposition,
            "case_id": n.case_id,
            "rule": n.rule,
            "host": n.host,
            "src_ip": n.src_ip,
            "db_user": n.db_user,
            "target_person": n.target_person,
            "link": n.link,
        });
        let resp = self
            .client
            .post(&self.url)
            .json(&payload)
            .send()
            // `without_url` strips the URL: reqwest attaches it to transport
            // errors (timeout/DNS/reset) and Display prints it — and the webhook
            // URL is a secret (Slack/Discord embed a token in the path).
            .await
            .map_err(|e| Error::Agent(format!("webhook post: {}", e.without_url())))?;
        if !resp.status().is_success() {
            let s = resp.status();
            let b = resp.text().await.unwrap_or_default();
            let snippet: String = b.chars().take(200).collect();
            return Err(Error::Agent(format!("webhook post {s}: {snippet}")));
        }
        Ok(())
    }
}

/// SMTP email sink (lettre, async tokio + rustls).
pub struct EmailSink {
    transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    from: lettre::message::Mailbox,
    to: Vec<lettre::message::Mailbox>,
    escalations_only: bool,
}

impl EmailSink {
    /// `None` when email is not configured — and when it is but cannot work, which
    /// is logged: an operator who set a mail server believes that mail is sent.
    pub fn from_env() -> Option<Self> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let host = var("GARMR_SMTP_HOST")?;
        match Self::build(&host, &var) {
            Ok(sink) => Some(sink),
            Err(why) => {
                tracing::error!(%host, "email notifications are OFF: {why}");
                None
            }
        }
    }

    fn build(
        host: &str,
        var: &dyn Fn(&str) -> Option<String>,
    ) -> std::result::Result<Self, String> {
        use lettre::transport::smtp::authentication::Credentials;
        use lettre::{AsyncSmtpTransport, Tokio1Executor};

        // Egress chokepoint: a denied SMTP relay → email disabled, checked BEFORE
        // building the lettre transport.
        garmr_core::egress::global()
            .check(garmr_core::EgressClass::Notify, host)
            .map_err(|e| e.to_string())?;
        let from: lettre::message::Mailbox = var("GARMR_SMTP_FROM")
            .ok_or("GARMR_SMTP_FROM is not set")?
            .parse()
            .map_err(|e| format!("GARMR_SMTP_FROM is not an address: {e}"))?;
        let wanted = var("GARMR_SMTP_TO").ok_or("GARMR_SMTP_TO is not set")?;
        let mut to: Vec<lettre::message::Mailbox> = Vec::new();
        for s in wanted.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match s.parse() {
                Ok(mailbox) => to.push(mailbox),
                // The others should still get their mail.
                Err(e) => {
                    tracing::error!("GARMR_SMTP_TO: {s:?} gets no mail, it is not an address: {e}")
                }
            }
        }
        if to.is_empty() {
            return Err("GARMR_SMTP_TO names nobody".into());
        }

        let set = |name: &str| std::env::var_os(name).is_some();
        let credentials = var("GARMR_SMTP_USER").zip(var("GARMR_SMTP_PASSWORD"));
        // STARTTLS (typically 587) vs implicit TLS (465). Both use rustls.
        let (builder, port) = if set("GARMR_SMTP_PLAINTEXT") {
            // A relay on the inside that speaks no TLS, which is common where
            // garmr runs without internet. Never with a password.
            if credentials.is_some() {
                return Err(
                    "GARMR_SMTP_PLAINTEXT would send GARMR_SMTP_PASSWORD unencrypted".into(),
                );
            }
            tracing::warn!(%host, "email notifications are sent UNENCRYPTED (GARMR_SMTP_PLAINTEXT)");
            let builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host);
            (builder, 25)
        } else if set("GARMR_SMTP_STARTTLS") {
            let builder = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host);
            (builder.map_err(|e| e.to_string())?, 587)
        } else {
            let builder = AsyncSmtpTransport::<Tokio1Executor>::relay(host);
            (builder.map_err(|e| e.to_string())?, 465)
        };
        let port = match var("GARMR_SMTP_PORT") {
            None => port,
            Some(p) => p
                .parse()
                .map_err(|_| format!("GARMR_SMTP_PORT {p:?} is not a port"))?,
        };
        let mut builder = builder
            .port(port)
            // A down/black-hole relay would otherwise stall the sequential triage
            // loop for lettre's 60s default per case; cap it lower.
            .timeout(Some(std::time::Duration::from_secs(15)));
        if let Some((user, password)) = credentials {
            builder = builder.credentials(Credentials::new(user, password));
        }
        Ok(Self {
            transport: builder.build(),
            from,
            to,
            escalations_only: !set("GARMR_SMTP_ALL"),
        })
    }
}

#[async_trait]
impl AlertSink for EmailSink {
    fn name(&self) -> &'static str {
        "email"
    }
    fn escalations_only(&self) -> bool {
        self.escalations_only
    }
    async fn deliver(&self, n: &Notification) -> Result<()> {
        use lettre::{AsyncTransport, Message};
        let mut builder = Message::builder()
            .from(self.from.clone())
            .subject(&n.subject);
        for rcpt in &self.to {
            builder = builder.to(rcpt.clone());
        }
        let msg = builder
            .body(n.body.clone())
            .map_err(|e| Error::Agent(format!("email build: {e}")))?;
        self.transport
            .send(msg)
            .await
            .map_err(|e| Error::Agent(format!("email send: {e}")))?;
        Ok(())
    }
}

/// Fans a verdict out to every configured channel (Matrix + extra sinks).
pub struct Notifier {
    matrix: Option<Arc<Matrix>>,
    sinks: Vec<Arc<dyn AlertSink>>,
    /// Domain profile deciding the actor/subject wording in the alert body.
    profile: garmr_core::DomainProfileKind,
    /// Console base URL, for the link back to the case.
    console_url: Option<String>,
}

impl Notifier {
    pub fn new(
        matrix: Option<Arc<Matrix>>,
        sinks: Vec<Arc<dyn AlertSink>>,
        profile: garmr_core::DomainProfileKind,
    ) -> Self {
        Self {
            matrix,
            sinks,
            profile,
            console_url: None,
        }
    }

    /// Put a link to the case in every notification. `None` or an empty string
    /// leaves the link out rather than sending a broken one.
    pub fn with_console_url(mut self, url: Option<&str>) -> Self {
        self.console_url = url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        self
    }

    /// A notifier with no channels — a no-op (used in tests / headless).
    pub fn disabled() -> Self {
        Self {
            matrix: None,
            sinks: Vec::new(),
            profile: garmr_core::DomainProfileKind::default(),
            console_url: None,
        }
    }

    /// Build the standard set of sinks from the environment (webhook + email),
    /// logging which ones activated.
    pub fn sinks_from_env() -> Vec<Arc<dyn AlertSink>> {
        let mut sinks: Vec<Arc<dyn AlertSink>> = Vec::new();
        if let Some(w) = WebhookSink::from_env() {
            tracing::info!(
                escalations_only = w.escalations_only,
                "webhook alert sink enabled (GARMR_WEBHOOK_URL)"
            );
            sinks.push(Arc::new(w));
        }
        if let Some(e) = EmailSink::from_env() {
            tracing::info!(
                escalations_only = e.escalations_only,
                "email alert sink enabled (GARMR_SMTP_*)"
            );
            sinks.push(Arc::new(e));
        }
        sinks
    }

    /// No channels configured — the caller can skip the routing gate entirely.
    pub fn is_empty(&self) -> bool {
        self.matrix.is_none() && self.sinks.is_empty()
    }

    /// Deliver a verdict to every channel. Returns true if AT LEAST ONE channel
    /// accepted the message, so the caller opens the throttle window only on a
    /// real delivery. Per-channel failures are logged, never fatal, and never
    /// block the other channels. A sink whose `escalations_only` is set is
    /// skipped for a non-escalation (not a failure).
    pub async fn deliver_verdict(&self, case: &Case, verdict: &Verdict, escalate: bool) -> bool {
        self.deliver(render(case, verdict, escalate, self.profile))
            .await
    }

    /// Deliver a case that reached the human queue without a verdict. Same
    /// channels and same return value as [`deliver_verdict`](Self::deliver_verdict).
    pub async fn deliver_untriaged(&self, case: &Case, reason: &str, escalate: bool) -> bool {
        self.deliver(render_untriaged(case, reason, escalate, self.profile))
            .await
    }

    /// Deliver a [`Notice`]. Returns what each channel it was meant for answered.
    pub async fn deliver_notice(&self, notice: &Notice) -> Vec<(&'static str, Result<()>)> {
        self.send(Notification {
            subject: notice.subject.clone(),
            body: notice.body.clone(),
            escalate: notice.page,
            severity: if notice.page { 8 } else { 4 },
            disposition: NOTICE.to_string(),
            case_id: String::new(),
            rule: String::new(),
            host: String::new(),
            src_ip: None,
            db_user: None,
            target_person: None,
            link: None,
        })
        .await
    }

    /// The names of the configured channels.
    pub fn channels(&self) -> Vec<&'static str> {
        let matrix = self.matrix.iter().map(|_| "matrix");
        matrix.chain(self.sinks.iter().map(|s| s.name())).collect()
    }

    async fn deliver(&self, n: Notification) -> bool {
        self.send(n).await.iter().any(|(_, sent)| sent.is_ok())
    }

    /// Send to every channel that takes it. A failure is logged and reported, and
    /// never keeps the message from the other channels.
    async fn send(&self, mut n: Notification) -> Vec<(&'static str, Result<()>)> {
        if let Some(base) = &self.console_url {
            // Case ids are UUIDs, so there is nothing to percent-encode.
            let link = match n.case_id.as_str() {
                "" => base.clone(),
                id => format!("{base}/investigations/{id}"),
            };
            n.body.push_str(&format!("\nOpen: {link}"));
            n.link = Some(link);
        }
        let mut answers = Vec::new();
        if let Some(m) = &self.matrix {
            answers.push(("matrix", m.post_alert(&n.body, n.escalate).await));
        }
        for sink in &self.sinks {
            if sink.escalations_only() && !n.escalate {
                continue;
            }
            answers.push((sink.name(), sink.deliver(&n).await));
        }
        for (channel, answer) in &answers {
            if let Err(e) = answer {
                tracing::warn!(%channel, case = %n.case_id, error = %e, "notification not delivered");
            }
        }
        answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use garmr_core::{Case, Detection, Disposition, Event, Verdict};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct RecordingSink {
        escalations_only: bool,
        fail: bool,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl AlertSink for RecordingSink {
        fn name(&self) -> &'static str {
            "recording"
        }
        fn escalations_only(&self) -> bool {
            self.escalations_only
        }
        async fn deliver(&self, _n: &Notification) -> Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(Error::Agent("boom".into()))
            } else {
                Ok(())
            }
        }
    }

    fn case_and_verdict(sev: u8) -> (Case, Verdict) {
        let case = Case::open(Detection {
            rule_id: "r".into(),
            rule_title: "t".into(),
            level: "high".into(),
            attack: vec![],
            event: Event {
                ts: chrono::Utc::now(),
                host: "pve".into(),
                service: "sshd".into(),
                source: "journald".into(),
                environment: "test".into(),
                severity: "warning".into(),
                log_type: "system".into(),
                message: "m".into(),
                fields: Default::default(),
            },
            observed_at: chrono::Utc::now(),
            realert_secs: None,
        });
        let verdict = Verdict {
            disposition: Disposition::Suspicious,
            severity: sev,
            confidence: 0.8,
            rationale: "r".into(),
            proposed_action: None,
        };
        (case, verdict)
    }

    async fn deliver_with(sink: Arc<RecordingSink>, escalate: bool) -> (bool, usize) {
        let n = Notifier::new(
            None,
            vec![sink.clone()],
            garmr_core::DomainProfileKind::default(),
        );
        let (c, v) = case_and_verdict(5);
        let delivered = n.deliver_verdict(&c, &v, escalate).await;
        (delivered, sink.calls.load(Ordering::SeqCst))
    }

    #[test]
    fn verdict_body_labels_follow_the_domain_profile() {
        use garmr_core::DomainProfileKind;
        let (mut case, verdict) = case_and_verdict(5);
        case.trigger
            .event
            .fields
            .insert("db_user".into(), "alice".into());
        case.trigger
            .event
            .fields
            .insert("target_person".into(), "bob".into());
        // Default (Generic) uses domain-neutral labels; the register profile opts
        // into its own wording. The register terms must NOT leak under Generic.
        let generic = crate::notify::format_verdict(&case, &verdict, DomainProfileKind::Generic);
        assert!(generic.contains("Actor: alice"));
        assert!(generic.contains("Data subject: bob"));
        assert!(!generic.contains("Case officer"));
        let register = crate::notify::format_verdict(&case, &verdict, DomainProfileKind::Register);
        assert!(register.contains("Case officer: alice"));
        assert!(register.contains("Looked-up person: bob"));
    }

    #[tokio::test]
    async fn escalations_only_sink_skips_non_escalation_but_fires_on_escalation() {
        let s = Arc::new(RecordingSink {
            escalations_only: true,
            ..Default::default()
        });
        // non-escalation → skipped (not called), nothing delivered
        assert_eq!(deliver_with(s.clone(), false).await, (false, 0));
        // escalation → fires, delivered
        assert_eq!(deliver_with(s, true).await, (true, 1));
    }

    #[tokio::test]
    async fn all_channel_sink_fires_on_every_verdict() {
        let s = Arc::new(RecordingSink {
            escalations_only: false,
            ..Default::default()
        });
        assert_eq!(deliver_with(s, false).await, (true, 1));
    }

    #[tokio::test]
    async fn failed_delivery_is_not_counted_as_delivered() {
        let s = Arc::new(RecordingSink {
            escalations_only: false,
            fail: true,
            ..Default::default()
        });
        // called once, but delivered=false → caller must NOT open the throttle window
        assert_eq!(deliver_with(s, true).await, (false, 1));
    }

    #[tokio::test]
    async fn a_half_configured_mail_server_is_an_error_and_not_silence() {
        let build = |from: &str, to: &str, port: &str| {
            let vars = [
                ("GARMR_SMTP_FROM", from),
                ("GARMR_SMTP_TO", to),
                ("GARMR_SMTP_PORT", port),
            ];
            EmailSink::build("127.0.0.1", &|name| {
                vars.iter()
                    .find(|(n, v)| *n == name && !v.is_empty())
                    .map(|(_, v)| v.to_string())
            })
        };
        let ok = build(
            "garmr <garmr@example.com>",
            "a@example.com, b@example.com",
            "",
        );
        assert_eq!(ok.ok().unwrap().to.len(), 2);
        let typo = build("garmr@example.com", "a@example.com, nobody", "");
        assert_eq!(typo.ok().unwrap().to.len(), 1, "a typo stops one, not all");
        for (from, to, port) in [
            ("", "a@example.com", ""),
            ("garmr", "a@example.com", ""),
            ("garmr@example.com", "", ""),
            ("garmr@example.com", "nobody, ,", ""),
            ("garmr@example.com", "a@example.com", "smtp"),
        ] {
            assert!(build(from, to, port).is_err(), "{from:?} {to:?} {port:?}");
        }
    }

    #[tokio::test]
    async fn a_notice_reaches_every_channel_it_is_urgent_enough_for() {
        let every = Arc::new(RecordingSink::default());
        let paging = Arc::new(RecordingSink {
            escalations_only: true,
            fail: true,
            ..Default::default()
        });
        let n = Notifier::new(
            None,
            vec![every.clone(), paging.clone()],
            Default::default(),
        );
        assert_eq!(n.channels().len(), 2);
        let notice = |page| Notice {
            subject: "s".into(),
            body: "b".into(),
            page,
        };
        let answers = n.deliver_notice(&notice(false)).await;
        assert_eq!(answers.len(), 1);
        let answers = n.deliver_notice(&notice(true)).await;
        let delivered: Vec<bool> = answers.iter().map(|(_, a)| a.is_ok()).collect();
        assert_eq!(delivered, [true, false], "each channel answers for itself");
    }

    #[tokio::test]
    async fn disabled_notifier_is_empty_and_delivers_nothing() {
        let n = Notifier::disabled();
        assert!(n.is_empty());
        let (c, v) = case_and_verdict(9);
        assert!(!n.deliver_verdict(&c, &v, true).await);
    }
}
