// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The environment loops page on `event_ts`, which the SENDER controls. These
//! tests pin that neither an event dated in the future nor any number of events
//! sharing one timestamp can silence the learner or the detector, be counted more
//! than once, or vanish.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, TimeZone};

use garmr_store::state::EnvPosition;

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

/// `n` events from `host` that share the timestamp `ts`, numbered from `first` so
/// that no two are the same event.
fn burst(host: &str, first: usize, n: usize, ts: DateTime<Utc>) -> Vec<garmr_core::Event> {
    (first..first + n)
        .map(|i| {
            let mut e = event(host, "10.0.0.2", ts);
            e.message = format!("{host} burst {i}");
            e
        })
        .collect()
}

/// `n` new peers of the trusted host `web-1` at `ts`. Each is one finding, so they
/// show what the detector examined without opening a case per burst event.
fn peers(first: usize, n: usize, ts: DateTime<Utc>) -> Vec<garmr_core::Event> {
    (first..first + n)
        .map(|i| event("web-1", &peer(i), ts))
        .collect()
}

fn peer(i: usize) -> String {
    format!("198.51.100.{i:03}")
}

/// Create the events table as it was before events had ids, holding `events`.
async fn store_without_ids(cfg: &garmr_core::Config, events: &[garmr_core::Event]) {
    use garmr_store::schema::{build_events_batch, events_schema, T_EVENTS};
    // The later columns were all appended to these nine.
    let nine: Vec<usize> = (0..9).collect();
    std::fs::create_dir_all(&cfg.store.warehouse_dir).unwrap();
    let wh = skade::open(&cfg.store.warehouse_dir).await.unwrap();
    let schema = events_schema().project(&nine).unwrap();
    let mut table = wh.table_or_create(T_EVENTS, &schema).await.unwrap();
    let rows = build_events_batch(events).unwrap();
    table.append(&[rows.project(&nine).unwrap()]).await.unwrap();
}

struct Rig {
    _dir: tempfile::TempDir,
    cfg: garmr_core::Config,
    store: Store,
    agent: Arc<Agent>,
}

impl Rig {
    async fn new() -> Self {
        Self::on_old_table(Vec::new()).await
    }

    /// A store upgraded from before events had ids, holding `old` from that time.
    async fn on_old_table(old: Vec<garmr_core::Event>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg: garmr_core::Config =
            toml::from_str(include_str!("../../../../garmr.example.toml")).unwrap();
        cfg.store.warehouse_dir = dir.path().join("wh");
        cfg.store.state_db = dir.path().join("state.redb");
        cfg.store.search_dir = dir.path().join("search");
        // A zero budget queues every case for a human before any LLM call.
        cfg.agent.daily_budget_usd = 0.0;
        if !old.is_empty() {
            store_without_ids(&cfg, &old).await;
        }
        let store = Store::open_writable(&cfg).await.unwrap();
        Self::with(dir, cfg, store)
    }

    fn with(dir: tempfile::TempDir, cfg: garmr_core::Config, store: Store) -> Self {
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
            cfg,
            store,
            agent,
        }
    }

    /// Stop garmr, rebuild the events table the way compaction does, and start
    /// again on what is on disk.
    async fn restart_compacted(self) -> Self {
        let Self {
            _dir: dir,
            cfg,
            store,
            agent,
        } = self;
        drop((store, agent));
        // The writer actor and any triage still hold their handles for a moment.
        let mut waited = 0;
        while garmr_store::StateStore::open(&cfg.store.state_db).is_err() {
            waited += 1;
            assert!(waited < 500, "the stopped store never let go of its files");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        garmr_store::events::compact_now(&cfg).await.unwrap();
        let store = Store::open_writable(&cfg).await.unwrap();
        Self::with(dir, cfg, store)
    }

    /// Start both loops as if everything up to and including `ts` were examined.
    fn start_at(&self, ts: DateTime<Utc>) {
        let to = EnvPosition::past(ts.timestamp_micros());
        for which in [EnvLoop::Learn, EnvLoop::Detect] {
            assert!(self
                .store
                .state
                .move_env_position(which, None, &to)
                .unwrap());
        }
    }

    /// Run both loops for `n` passes, one minute apart, from `t0() + from` minutes.
    async fn passes(&self, from: i64, n: i64) {
        for tick in from..from + n {
            self.learn(t0() + mins(tick)).await;
            self.detect(t0() + mins(tick)).await;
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
        let position = self.store.state.env_position(EnvLoop::Learn).unwrap();
        position.map(|p| p.event_ts_us)
    }

    fn detect_wm(&self) -> Option<i64> {
        let position = self.store.state.env_position(EnvLoop::Detect).unwrap();
        position.map(|p| p.event_ts_us)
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

    /// What the two loops made of a burst, side by side so that neither hides the
    /// other: how often the learner counted `host`, and the detector's new peers.
    fn examined(&self, host: &str) -> (u64, Vec<String>) {
        (self.sightings(host), self.new_peers())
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
    rig.start_at(t0() - mins(5));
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
    rig.start_at(t0() - mins(5));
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
    rig.start_at(t0() - mins(5));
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
    rig.start_at(t0() - mins(5));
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
    rig.start_at(y2036());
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
    rig.start_at(t0());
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
    report_held_back(&rig.store, EnvLoop::Learn, at(t0()), &mut peak).await;
    assert_eq!(peak, 0, "nothing stored, nothing held back");

    rig.ingest(vec![
        event("on-time", "10.0.0.1", t0()),
        event("fast-clock", "10.0.0.2", t0() + mins(10)),
        event("poison", "10.0.0.3", y2036()),
    ])
    .await;
    // `peak` is what the next warning has to exceed, so a standing backlog is
    // logged when it appears and not again on every pass.
    report_held_back(&rig.store, EnvLoop::Learn, at(t0()), &mut peak).await;
    assert_eq!(peak, 2);
    report_held_back(&rig.store, EnvLoop::Learn, at(t0() + mins(10)), &mut peak).await;
    assert_eq!(peak, 2);
    assert!(
        garmr_core::metrics::registry()
            .render()
            .contains("garmr_env_held_back_events{loop=\"learn\"} 1"),
        "the gauge follows the current count, not the peak"
    );
    // Drained: a later backlog is news again.
    report_held_back(&rig.store, EnvLoop::Learn, at(y2036()), &mut peak).await;
    assert_eq!(peak, 0);
}

/// More than two whole scan pages.
const BURST: usize = 12_000;

#[tokio::test]
async fn both_loops_get_past_a_burst_that_shares_one_timestamp() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    let t = t0() - mins(1);
    rig.start_at(t0() - mins(5));
    let mut events = burst("burst", 0, BURST, t);
    events.extend(peers(0, 20, t));
    rig.ingest(events).await;
    rig.ingest(vec![
        event("after", "10.0.0.3", t0()),
        event("web-1", &peer(99), t0()),
    ])
    .await;

    // However large the burst, one pass holds at most one page of it in memory.
    let page = env_scan::next_page(&rig.store, EnvLoop::Learn, t0()).await;
    assert_eq!(page.unwrap().rows.len(), 5_000);

    // Three pages hold it all; the extra passes show nothing is read again.
    rig.passes(1, 5).await;
    let mut expected: Vec<String> = (0..20).map(peer).collect();
    expected.push(peer(99));
    assert_eq!(rig.examined("burst"), (BURST as u64, expected));
    assert_eq!(rig.sightings("after"), 1);
}

#[tokio::test]
async fn both_loops_get_past_a_burst_of_exactly_one_page() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    let t = t0() - mins(1);
    rig.start_at(t0() - mins(5));
    let mut events = burst("burst", 0, 4_990, t);
    events.extend(peers(0, 10, t));
    rig.ingest(events).await;
    rig.ingest(vec![event("web-1", &peer(99), t0())]).await;
    rig.passes(1, 4).await;
    let mut expected: Vec<String> = (0..10).map(peer).collect();
    expected.push(peer(99));
    assert_eq!(rig.examined("burst"), (4_990, expected));
}

#[tokio::test]
async fn events_that_join_a_timestamp_already_being_read_are_examined_once() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    let t = t0() - mins(1);
    rig.start_at(t0() - mins(5));
    let mut first = burst("burst", 0, 6_000, t);
    first.extend(peers(0, 10, t));
    rig.ingest(first).await;
    rig.passes(1, 1).await;
    // The cursor now stands inside the timestamp. Event ids are hashes, so most of
    // these sort below ids it has already passed.
    let mut second = burst("burst", 6_000, 3_000, t);
    second.extend(peers(10, 10, t));
    rig.ingest(second).await;
    rig.passes(2, 3).await;
    assert_eq!(rig.examined("burst"), (9_000, (0..20).map(peer).collect()));

    // And once more after the timestamp has been read to its end.
    let mut third = burst("burst", 9_000, 10, t);
    third.extend(peers(20, 2, t));
    rig.ingest(third).await;
    rig.passes(5, 2).await;
    assert_eq!(rig.examined("burst"), (9_010, (0..22).map(peer).collect()));
}

#[tokio::test]
async fn a_restart_and_a_compaction_inside_a_burst_lose_and_repeat_nothing() {
    let mut rig = Rig::new().await;
    rig.trust("web-1");
    let t = t0() - mins(1);
    rig.start_at(t0() - mins(5));
    // Several appends, so there are several files for the rebuild to merge.
    for part in 0..6 {
        let mut events = burst("burst", part * 2_000, 2_000, t);
        events.extend(peers(part * 3, 3, t));
        rig.ingest(events).await;
    }
    for pass in 1..=3 {
        rig.passes(pass, 1).await;
        rig = rig.restart_compacted().await;
    }
    rig.passes(4, 2).await;
    assert_eq!(
        rig.examined("burst"),
        (BURST as u64, (0..18).map(peer).collect())
    );
}

#[tokio::test]
async fn a_batch_resent_after_a_restart_inside_a_burst_is_not_counted_again() {
    let mut rig = Rig::new().await;
    rig.trust("web-1");
    let t = t0() - mins(1);
    rig.start_at(t0() - mins(5));
    let mut events = burst("burst", 0, 7_000, t);
    events.extend(peers(0, 10, t));
    rig.ingest(events.clone()).await;
    rig.passes(1, 1).await;
    // The sender never saw the acknowledgement, and ingest dedup is in memory, so
    // the restarted store accepts and stores the whole batch a second time.
    rig = rig.restart_compacted().await;
    rig.ingest(events).await;
    rig.passes(2, 5).await;
    assert_eq!(rig.examined("burst"), (7_000, (0..10).map(peer).collect()));
}

#[tokio::test]
async fn events_stored_behind_the_position_are_found_and_not_lost() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    let t = t0() - mins(1);
    rig.start_at(t0() - mins(5));
    let mut first = burst("burst", 0, 10, t);
    first.extend(peers(0, 2, t));
    rig.ingest(first).await;
    rig.passes(1, 1).await;
    // Pretend the server clock ran an hour fast when it stored those and was then set
    // right: what it stores next, with the same timestamp, sorts before them.
    for which in [EnvLoop::Learn, EnvLoop::Detect] {
        let from = rig.store.state.env_position(which).unwrap().unwrap();
        let mut to = from.clone();
        let tie = to.tie.as_mut().unwrap();
        tie.ingest_time_us += 3_600_000_000;
        tie.before += 1; // the event the position stood at now sorts before it
        let state = &rig.store.state;
        assert!(state.move_env_position(which, Some(&from), &to).unwrap());
    }
    rig.passes(2, 1).await;
    assert_eq!(
        rig.sightings("burst"),
        10,
        "nothing new, nothing read again"
    );

    let mut second = burst("missed", 0, 3, t);
    second.extend(peers(2, 1, t));
    rig.ingest(second).await;
    rig.passes(3, 4).await;
    // Found, at the documented price: that timestamp is examined a second time. Once.
    assert_eq!(rig.sightings("missed"), 3);
    assert_eq!(rig.sightings("burst"), 20);
    let twice_then_new = [0, 0, 1, 1, 2].map(peer);
    assert_eq!(rig.new_peers(), twice_then_new);
}

#[tokio::test]
async fn a_crash_before_the_findings_are_stored_repeats_no_case() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    rig.start_at(t0() - mins(5));
    rig.ingest(peers(0, 3, t0() - mins(1))).await;
    // The crash: the page's cases were opened, and nothing else of it was stored.
    let now = t0();
    let page = env_scan::next_page(&rig.store, EnvLoop::Detect, now).await;
    let events: Vec<_> = page.unwrap().rows.into_iter().map(|(e, _)| e).collect();
    let view = garmr_analytics::envdetect::TrustedView::load(&rig.store, None, now).unwrap();
    let policy = garmr_analytics::ensemble::EnsemblePolicy::default();
    for f in garmr_analytics::envdetect::env_edge_findings(&events, &view, &policy, 1, now) {
        let inflight = Inflight::default();
        handle_detection(&rig.store, &rig.agent, 900, &inflight, f.into_detection())
            .await
            .unwrap();
    }
    assert_eq!(rig.store.state.list_cases().unwrap().len(), 3);
    assert!(rig.new_peers().is_empty());

    rig.passes(1, 2).await;
    assert_eq!(rig.store.state.list_cases().unwrap().len(), 3);
    assert_eq!(rig.new_peers(), [0, 1, 2].map(peer));
}

#[tokio::test]
async fn events_from_before_ids_existed_are_not_read_again_on_every_pass() {
    let t = t0() - mins(1);
    let mut old = burst("old", 0, 3, t);
    old.extend(peers(0, 1, t));
    let rig = Rig::on_old_table(old).await;
    rig.trust("web-1");
    // The columns added since can be queried once an event is stored with them.
    rig.ingest(vec![event("first", "10.0.0.3", t0() - mins(9))])
        .await;
    rig.start_at(t0() - mins(5));
    rig.passes(1, 4).await;
    assert_eq!(rig.examined("old"), (3, vec![peer(0)]));

    // Events with ids may still join their timestamp.
    let mut new = burst("new", 0, 3, t);
    new.extend(peers(1, 1, t));
    rig.ingest(new).await;
    rig.passes(5, 3).await;
    assert_eq!(rig.examined("old"), (3, vec![peer(0), peer(1)]));
    assert_eq!(rig.sightings("new"), 3);
}

#[tokio::test]
async fn more_than_a_page_of_events_from_before_ids_existed_does_not_stall_the_loops() {
    let t = t0() - mins(1);
    let rig = Rig::on_old_table(burst("old", 0, 6_000, t)).await;
    rig.trust("web-1");
    let mut new = burst("new", 0, 3, t);
    new.push(event("after", "10.0.0.3", t0()));
    new.push(event("web-1", &peer(99), t0()));
    rig.ingest(new).await;
    rig.start_at(t0() - mins(5));
    rig.passes(1, 5).await;
    // Nothing tells the old ones apart, so only one page of them can be examined.
    // That is logged, and everything with an id is still reached, once.
    assert_eq!(rig.examined("old"), (5_000, vec![peer(99)]));
    assert_eq!((rig.sightings("new"), rig.sightings("after")), (3, 1));
}

/// Erase `host` at `at`, as `garmr erase` leaves it: the obligation stays.
fn erase(rig: &Rig, host: &str, at: DateTime<Utc>) {
    let tombstone = garmr_core::Tombstone {
        id: "erase-test".into(),
        field: garmr_core::EraseField::Host,
        value: host.into(),
        from_us: None,
        to_us: None,
        placed_at: at,
        reason: "test".into(),
    };
    rig.store.state.put_tombstone(&tombstone).unwrap();
}

#[tokio::test]
async fn a_late_event_of_an_erased_subject_makes_no_case_and_no_finding() {
    let rig = Rig::new().await;
    rig.trust("web-1");
    rig.trust("web-2");
    rig.start_at(t0() - mins(5));
    erase(&rig, "web-1", t0() - mins(2));
    rig.ingest(vec![
        event("web-1", &peer(1), t0() - mins(3)),
        event("web-1", &peer(2), t0() - mins(1)), // from after the erasure
        event("web-2", &peer(3), t0() - mins(3)), // about someone else
    ])
    .await;
    rig.passes(0, 2).await;
    assert_eq!(rig.new_peers(), [2, 3].map(peer));
    let cases = rig.store.state.list_cases().unwrap();
    let mut about: Vec<_> = cases
        .iter()
        .map(|c| c.trigger.event.src_ip().unwrap())
        .collect();
    about.sort();
    assert_eq!(about, [2, 3].map(peer));
}

/// A rule that matched an event on `web-1` at `ts`.
fn detection(ts: DateTime<Utc>) -> Detection {
    Detection {
        rule_id: "rule".into(),
        rule_title: "title".into(),
        level: "high".into(),
        attack: vec![],
        event: event("web-1", "198.51.100.1", ts),
        observed_at: t0(),
        realert_secs: None,
    }
}

/// Handle it as `serve` does. Returns the number of cases, and whether a repeat of it
/// would be held back.
async fn serve(rig: &Rig, detection: Detection) -> (usize, bool) {
    let key = detection.dedup_key();
    handle_detection(&rig.store, &rig.agent, 900, &Inflight::default(), detection)
        .await
        .unwrap();
    traces(rig, &key)
}

/// The same for `replay` and the other commands that detect once.
async fn replay(rig: &Rig, detection: Detection) -> (usize, bool) {
    let key = detection.dedup_key();
    crate::cmd::open_and_triage(&rig.store, &rig.agent, detection)
        .await
        .unwrap();
    traces(rig, &key)
}

fn traces(rig: &Rig, key: &str) -> (usize, bool) {
    let state = &rig.store.state;
    let held_back = state.suppression_last(key).unwrap().is_some();
    (state.list_cases().unwrap().len(), held_back)
}

#[tokio::test]
async fn a_detection_on_an_erased_event_leaves_no_trace() {
    let (erased, later) = (detection(t0() - mins(1)), detection(t0() + mins(1)));
    let rig = Rig::new().await;
    erase(&rig, "web-1", t0());
    assert_eq!(serve(&rig, erased.clone()).await, (0, false));
    assert_eq!(serve(&rig, later.clone()).await, (1, true));

    let rig = Rig::new().await;
    erase(&rig, "web-1", t0());
    assert_eq!(replay(&rig, erased).await, (0, false));
    assert_eq!(replay(&rig, later).await, (1, true));
}

#[tokio::test]
async fn erasures_that_cannot_be_read_hide_no_detection() {
    let rig = Rig::new().await;
    erase(&rig, "web-1", t0());
    crate::cmd::erase_tests::break_row(&rig.store.state, "placed_at");
    assert_eq!(serve(&rig, detection(t0() - mins(1))).await, (1, true));
}
