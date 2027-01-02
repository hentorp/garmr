// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! A detection no model judged still reaches a person: with the LLM turned off,
//! with its endpoint down, and whichever channel the operator configured.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use garmr_agent::{Agent, AlertSink, McpClients, Notification, Notifier};
use garmr_core::{Case, CaseState, Config, Detection, Event, Result};
use garmr_llm::{DisabledProvider, ModelRouter};
use garmr_route::AlertRouter;
use garmr_store::Store;

/// What one channel was sent.
#[derive(Clone)]
struct Sent {
    subject: String,
    body: String,
    disposition: String,
    severity: u8,
    escalate: bool,
    link: Option<String>,
}

#[derive(Default)]
struct Channel {
    escalations_only: bool,
    sent: Mutex<Vec<Sent>>,
}

impl Channel {
    fn paging() -> Arc<Self> {
        Arc::new(Self {
            escalations_only: true,
            ..Default::default()
        })
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl AlertSink for Channel {
    fn name(&self) -> &'static str {
        "test channel"
    }
    fn escalations_only(&self) -> bool {
        self.escalations_only
    }
    async fn deliver(&self, n: &Notification) -> Result<()> {
        self.sent.lock().unwrap().push(Sent {
            subject: n.subject.clone(),
            body: n.body.clone(),
            disposition: n.disposition.clone(),
            severity: n.severity,
            escalate: n.escalate,
            link: n.link.clone(),
        });
        Ok(())
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    store: Store,
    agent: Agent,
}

/// An agent whose model answers every call with an error.
async fn rig(budget_usd: f64, throttle_secs: u64, channels: &[&Arc<Channel>]) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg: Config = toml::from_str(include_str!("../../../garmr.example.toml")).unwrap();
    cfg.store.warehouse_dir = dir.path().join("wh");
    cfg.store.state_db = dir.path().join("state.redb");
    cfg.store.search_dir = dir.path().join("search");
    cfg.agent.daily_budget_usd = budget_usd;
    let store = Store::open_writable(&cfg).await.unwrap();
    let sinks = channels
        .iter()
        .map(|c| (*c).clone() as Arc<dyn AlertSink>)
        .collect();
    let notifier = Notifier::new(None, sinks, Default::default())
        .with_console_url(Some("https://garmr.example.com/"));
    let provider = Arc::new(DisabledProvider::new("the endpoint is down"));
    let agent = Agent::new(
        Arc::new(ModelRouter::for_default(provider, &cfg.agent)),
        store.clone(),
        Arc::new(RwLock::new(Arc::new(HashMap::new()))),
        cfg.agent.clone(),
        Arc::new(notifier),
        Arc::new(AlertRouter::new(store.state.clone(), throttle_secs)),
        7,
        McpClients::disabled(),
    );
    Rig {
        _dir: dir,
        store,
        agent,
    }
}

fn case(rule: &str, level: &str, host: &str) -> Case {
    Case::open(Detection {
        rule_id: rule.into(),
        rule_title: "A new administrator".into(),
        level: level.into(),
        attack: vec![],
        event: Event {
            ts: chrono::Utc::now(),
            host: host.into(),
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
    })
}

#[tokio::test]
async fn with_the_llm_off_a_high_rule_pages_and_says_nobody_has_looked() {
    let (every, paging) = (Arc::new(Channel::default()), Channel::paging());
    let rig = rig(0.0, 0, &[&every, &paging]).await;
    let mut case = case("new-admin", "high", "web-1");
    rig.agent.triage(&mut case).await.unwrap();

    assert_eq!(case.state, CaseState::NeedsHuman);
    for channel in [&every, &paging] {
        let sent = channel.sent();
        assert_eq!(sent.len(), 1);
        let n = &sent[0];
        assert!(n.escalate);
        assert_eq!(n.disposition, "Untriaged");
        assert_eq!(n.severity, 7);
        assert!(n.subject.contains("new-admin on web-1"), "{}", n.subject);
        assert!(n.body.contains("not triaged"), "{}", n.body);
        assert!(n.body.contains("triage is turned off"), "{}", n.body);
        let link = format!("https://garmr.example.com/investigations/{}", case.id);
        assert!(n.body.contains(&link), "{}", n.body);
        assert_eq!(n.link.as_deref(), Some(link.as_str()));
    }
}

#[tokio::test]
async fn a_low_rule_is_reported_but_pages_nobody() {
    let (every, paging) = (Arc::new(Channel::default()), Channel::paging());
    let rig = rig(0.0, 0, &[&every, &paging]).await;
    let mut case = case("chatter", "low", "web-1");
    rig.agent.triage(&mut case).await.unwrap();
    assert_eq!(every.sent().len(), 1);
    assert!(!every.sent()[0].escalate);
    assert!(paging.sent().is_empty());
}

#[tokio::test]
async fn a_failing_model_queues_the_case_and_says_so() {
    let every = Arc::new(Channel::default());
    let rig = rig(5.0, 0, &[&every]).await;
    let mut case = case("new-admin", "critical", "web-1");
    rig.agent.triage(&mut case).await.unwrap();

    let stored = rig.store.state.get_case(&case.id).unwrap().unwrap();
    assert_eq!(stored.state, CaseState::NeedsHuman);
    let sent = every.sent();
    assert_eq!(sent.len(), 1);
    let body = &sent[0].body;
    assert!(body.contains("the endpoint is down"), "{body}");
}

/// Nobody judged these, so unlike an escalated verdict they do not get past the
/// per-rule throttle — and what was held back is on the case.
#[tokio::test]
async fn a_rule_that_fires_all_over_the_fleet_notifies_once() {
    let every = Arc::new(Channel::default());
    let rig = rig(0.0, 3600, &[&every]).await;
    let mut cases: Vec<Case> = (0..5)
        .map(|i| case("new-admin", "high", &format!("web-{i}")))
        .collect();
    for case in &mut cases {
        rig.agent.triage(case).await.unwrap();
    }
    assert_eq!(every.sent().len(), 1);
    let last = rig.store.state.get_case(&cases[4].id).unwrap().unwrap();
    assert!(last.transcript.iter().any(|t| t.actor == "router"));
}
