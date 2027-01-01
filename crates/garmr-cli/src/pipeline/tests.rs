// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The environment loops page on `event_ts`, which the SENDER controls. These
//! tests pin that one event dated in the future can neither silence the learner
//! or the detector, nor be counted more than once, nor vanish.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, TimeZone};

use super::*;

/// The tick time every test starts from. Fixed, so nothing here depends on the
/// wall clock.
fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()
}

/// The poison date: far enough ahead that waiting it out is not recovery.
fn y2036() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2036, 1, 1, 0, 0, 0).unwrap()
}

fn event(host: &str, src_ip: &str, ts: DateTime<Utc>) -> garmr_core::Event {
    garmr_core::Event {
        ts,
        host: host.into(),
        service: "sshd".into(),
        source: "syslog".into(),
        environment: "test".into(),
        severity: "info".into(),
        log_type: "system".into(),
        message: format!("connection to {host} from {src_ip} at {ts}"),
        fields: BTreeMap::from([("src_ip".to_string(), src_ip.to_string())]),
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    store: Store,
    agent: Arc<Agent>,
}

impl Rig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg: garmr_core::Config =
            toml::from_str(include_str!("../../../../garmr.example.toml")).unwrap();
        cfg.store.warehouse_dir = dir.path().join("wh");
        cfg.store.state_db = dir.path().join("state.redb");
        cfg.store.search_dir = dir.path().join("search");
        // A zero budget queues every case for a human before any LLM call.
        cfg.agent.daily_budget_usd = 0.0;
        let store = Store::open_writable(&cfg).await.unwrap();
        let provider = Arc::new(garmr_llm::DisabledProvider::new("test"));
        let agent = Arc::new(Agent::new(
            Arc::new(garmr_llm::ModelRouter::for_default(provider, &cfg.agent)),
            store.clone(),
            Arc::new(std::sync::RwLock::new(Arc::new(
                std::collections::HashMap::new(),
            ))),
            cfg.agent.clone(),
            Arc::new(garmr_agent::Notifier::disabled()),
            Arc::new(garmr_route::AlertRouter::new(store.state.clone(), 0)),
            7,
            garmr_agent::McpClients::disabled(),
        ));
        Self {
            _dir: dir,
            store,
            agent,
        }
    }

    async fn ingest(&self, events: Vec<garmr_core::Event>) {
        let n = events.len();
        assert_eq!(self.store.events.append(events).await.unwrap(), n);
    }

    async fn learn(&self, now: DateTime<Utc>) {
        let policy = garmr_core::PromotionPolicy::default();
        env_learn_tick(&self.store, &policy, false, now).await;
    }

    async fn detect(&self, now: DateTime<Utc>) {
        let policy = garmr_analytics::ensemble::EnsemblePolicy::default();
        let inflight = Inflight::default();
        env_detect_tick(&self.store, &policy, 1, &self.agent, 900, &inflight, now).await;
    }

    fn learn_wm(&self) -> Option<i64> {
        self.store.state.env_learn_watermark_us().unwrap()
    }

    fn detect_wm(&self) -> Option<i64> {
        self.store.state.env_detect_watermark_us().unwrap()
    }

    /// How many times the learner counted `host` (its role fact is sighted once
    /// per event). `0` = never learned.
    fn sightings(&self, host: &str) -> u64 {
        let observations = self.store.state.list_env_observations().unwrap();
        observations
            .iter()
            .filter(|o| o.entity.id == host && o.attribute == "role")
            .filter_map(|o| self.store.state.sighting_for(&o.fact_id).unwrap())
            .map(|s| s.observation_count)
            .sum()
    }

    /// The new-peer addresses the detector has reported, one per finding row.
    fn new_peers(&self) -> Vec<String> {
        let mut ips: Vec<String> = self
            .store
            .state
            .list_findings()
            .unwrap()
            .iter()
            .filter(|f| f.detector == "env-new-edge")
            .filter_map(|f| f.event.src_ip().map(str::to_string))
            .collect();
        ips.sort();
        ips
    }

    /// Give `host` a Trusted baseline, so a peer outside it is a finding.
    fn trust(&self, host: &str) {
        let known = [(event(host, "10.0.0.1", t0()), None)];
        let policy = garmr_core::PromotionPolicy::default();
        for o in garmr_core::derive_candidates_bound(&known, &policy, t0(), false) {
            self.store.state.append_observation(&o).unwrap();
            self.store
                .state
                .append_transition(&garmr_core::FactTransition {
                    transition_id: format!("tr-{}", o.fact_id),
                    fact_id: o.fact_id.clone(),
                    to_state: garmr_core::FactState::Trusted,
                    from_state: garmr_core::FactState::Candidate,
                    reason: "test baseline".into(),
                    actor: "test".into(),
                    target_observation_id: o.observation_id.clone(),
                    quarantine_until: None,
                    supersedes: None,
                    audit_id: "test-audit".into(),
                    recorded_at: t0(),
                })
                .unwrap();
        }
    }
}

fn mins(n: i64) -> Duration {
    Duration::minutes(n)
}

#[tokio::test]
async fn learner_survives_a_future_dated_event() {
    let rig = Rig::new().await;
    let start = (t0() - mins(5)).timestamp_micros();
    rig.store.state.set_env_learn_watermark_us(start).unwrap();
    rig.ingest(vec![
        event("before", "10.0.0.1", t0() - mins(1)),
        event("poison", "10.0.0.2", y2036()),
    ])
    .await;
    rig.learn(t0()).await;
    assert_eq!(
        rig.learn_wm(),
        Some((t0() - mins(1)).timestamp_micros()),
        "the watermark must stop at the newest event that is not in the future"
    );

    // Ordinary traffic after the poison is still learned, exactly once, and the
    // future row is not re-read (and re-counted) on every pass.
    rig.ingest(vec![event("after", "10.0.0.3", t0() + mins(1))])
        .await;
    for tick in 2..5 {
        rig.learn(t0() + mins(tick)).await;
    }
    assert_eq!(rig.sightings("before"), 1);
    assert_eq!(rig.sightings("after"), 1);
    assert_eq!(rig.sightings("poison"), 0);
}

#[tokio::test]
async fn detector_survives_a_future_dated_event() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    let start = (t0() - mins(5)).timestamp_micros();
    rig.store.state.set_env_detect_watermark_us(start).unwrap();
    rig.ingest(vec![
        event("web-1", "198.51.100.1", t0() - mins(1)),
        event("web-1", "198.51.100.99", y2036()),
    ])
    .await;
    rig.detect(t0()).await;
    assert_eq!(
        rig.detect_wm(),
        Some((t0() - mins(1)).timestamp_micros()),
        "the watermark must stop at the newest event that is not in the future"
    );

    rig.ingest(vec![event("web-1", "198.51.100.2", t0() + mins(1))])
        .await;
    for tick in 2..5 {
        rig.detect(t0() + mins(tick)).await;
    }
    // One finding per event: a re-read row would append another each pass.
    assert_eq!(rig.new_peers(), ["198.51.100.1", "198.51.100.2"]);
}

#[tokio::test]
async fn a_future_dated_event_is_consumed_once_when_its_time_comes() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    let start = (t0() - mins(5)).timestamp_micros();
    rig.store.state.set_env_learn_watermark_us(start).unwrap();
    rig.store.state.set_env_detect_watermark_us(start).unwrap();
    // A sender whose clock runs ten minutes fast, next to one that is on time.
    rig.ingest(vec![
        event("on-time", "10.0.0.1", t0() - mins(1)),
        event("fast-clock", "10.0.0.2", t0() + mins(10)),
        event("web-1", "198.51.100.10", t0() + mins(10)),
    ])
    .await;
    for tick in [0, 5] {
        rig.learn(t0() + mins(tick)).await;
        rig.detect(t0() + mins(tick)).await;
    }
    assert_eq!(rig.sightings("on-time"), 1);
    assert_eq!(rig.sightings("fast-clock"), 0, "held back, not yet due");
    assert!(rig.new_peers().is_empty(), "held back, not yet due");

    for tick in [10, 15] {
        rig.learn(t0() + mins(tick)).await;
        rig.detect(t0() + mins(tick)).await;
    }
    assert_eq!(rig.sightings("fast-clock"), 1);
    assert_eq!(rig.new_peers(), ["198.51.100.10"]);
}

#[tokio::test]
async fn a_page_full_of_future_dated_events_does_not_starve_live_ones() {
    let rig = Rig::new().await;
    let start = (t0() - mins(5)).timestamp_micros();
    rig.store.state.set_env_learn_watermark_us(start).unwrap();
    // More than one whole scan page, all ahead of the clock.
    rig.ingest(
        (0..6_000)
            .map(|i| event("poison", "10.0.0.2", y2036() + Duration::seconds(i)))
            .collect(),
    )
    .await;
    rig.learn(t0()).await;
    rig.ingest(vec![event("live", "10.0.0.3", t0() + mins(1))])
        .await;
    rig.learn(t0() + mins(2)).await;
    assert_eq!(rig.sightings("live"), 1);
    assert_eq!(rig.sightings("poison"), 0);
}

#[tokio::test]
async fn first_run_seeds_from_the_newest_event_that_is_not_in_the_future() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    rig.ingest(vec![
        event("web-1", "198.51.100.1", t0() - mins(1)),
        event("web-1", "198.51.100.99", y2036()),
    ])
    .await;
    rig.learn(t0()).await;
    rig.detect(t0()).await;
    let newest = Some((t0() - mins(1)).timestamp_micros());
    assert_eq!(rig.learn_wm(), newest);
    assert_eq!(rig.detect_wm(), newest);

    // Live from here on: history stays skipped, the next event is picked up.
    rig.ingest(vec![
        event("live", "10.0.0.3", t0() + mins(1)),
        event("web-1", "198.51.100.2", t0() + mins(1)),
    ])
    .await;
    rig.learn(t0() + mins(2)).await;
    rig.detect(t0() + mins(2)).await;
    assert_eq!(rig.sightings("live"), 1);
    assert_eq!(rig.new_peers(), ["198.51.100.2"]);
}

#[tokio::test]
async fn first_run_with_only_future_dated_events_does_not_seed() {
    let rig = Rig::new().await;
    rig.ingest(vec![event("poison", "10.0.0.2", y2036())]).await;
    rig.learn(t0()).await;
    rig.detect(t0()).await;
    assert_eq!(rig.learn_wm(), None);
    assert_eq!(rig.detect_wm(), None);
}

#[tokio::test]
async fn a_stored_watermark_in_the_future_is_recovered() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    // What an affected instance holds after an upgrade: both cursors at 2036.
    let poisoned = y2036().timestamp_micros();
    rig.store
        .state
        .set_env_learn_watermark_us(poisoned)
        .unwrap();
    rig.store
        .state
        .set_env_detect_watermark_us(poisoned)
        .unwrap();
    rig.ingest(vec![
        event("missed", "10.0.0.1", t0() - mins(60)),
        event("web-1", "198.51.100.1", t0() - mins(60)),
        event("web-1", "198.51.100.99", y2036()),
    ])
    .await;
    rig.learn(t0()).await;
    rig.detect(t0()).await;
    let newest = Some((t0() - mins(60)).timestamp_micros());
    assert_eq!(rig.learn_wm(), newest);
    assert_eq!(rig.detect_wm(), newest);

    rig.ingest(vec![
        event("live", "10.0.0.3", t0() + mins(1)),
        event("web-1", "198.51.100.2", t0() + mins(1)),
    ])
    .await;
    rig.learn(t0() + mins(2)).await;
    rig.detect(t0() + mins(2)).await;
    assert_eq!(rig.sightings("live"), 1);
    // Like a first run, recovery resumes from live traffic; it does not replay
    // the backlog as fresh findings.
    assert_eq!(rig.sightings("missed"), 0);
    assert_eq!(rig.new_peers(), ["198.51.100.2"]);
}

#[tokio::test]
async fn a_clock_behind_every_stored_event_does_not_rewind_the_watermarks() {
    // A host that boots with its clock reset sees every healthy watermark "in
    // the future". Rewinding to that clock would replay the whole history once
    // the time is corrected, so with nothing to reseed from, nothing moves.
    let rig = Rig::new().await;
    let wm = t0().timestamp_micros();
    rig.store.state.set_env_learn_watermark_us(wm).unwrap();
    rig.store.state.set_env_detect_watermark_us(wm).unwrap();
    rig.ingest(vec![event("web-1", "10.0.0.1", t0())]).await;
    let reset = Utc.with_ymd_and_hms(1970, 1, 1, 0, 1, 0).unwrap();
    rig.learn(reset).await;
    rig.detect(reset).await;
    assert_eq!(rig.learn_wm(), Some(wm));
    assert_eq!(rig.detect_wm(), Some(wm));
}

#[tokio::test]
async fn held_back_events_are_counted_and_warned_about_once() {
    let rig = Rig::new().await;
    let mut peak = 0;
    let at = |t: DateTime<Utc>| t.timestamp_micros();
    report_held_back(&rig.store, EnvCursor::Learn, at(t0()), &mut peak).await;
    assert_eq!(peak, 0, "nothing stored, nothing held back");

    rig.ingest(vec![
        event("on-time", "10.0.0.1", t0()),
        event("fast-clock", "10.0.0.2", t0() + mins(10)),
        event("poison", "10.0.0.3", y2036()),
    ])
    .await;
    // `peak` is what the next warning has to exceed, so a standing backlog is
    // logged when it appears and not again on every pass.
    report_held_back(&rig.store, EnvCursor::Learn, at(t0()), &mut peak).await;
    assert_eq!(peak, 2);
    report_held_back(&rig.store, EnvCursor::Learn, at(t0() + mins(10)), &mut peak).await;
    assert_eq!(peak, 2);
    assert!(
        garmr_core::metrics::registry()
            .render()
            .contains("garmr_env_held_back_events{loop=\"learn\"} 1"),
        "the gauge follows the current count, not the peak"
    );
    // Drained: a later backlog is news again.
    report_held_back(&rig.store, EnvCursor::Learn, at(y2036()), &mut peak).await;
    assert_eq!(peak, 0);
}
