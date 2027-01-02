// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Keeps count of what comes in, by system and by kind of security event, as it comes in.
//!
//! Asking the event store instead would mean reading every event of the last months each
//! time somebody opens the page, and it forgets what has been sealed away.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use garmr_core::coverage::{LogKind, LogSender};
use garmr_core::Event;
use garmr_detect::RuleLogs;
use garmr_store::state::StateStore;

/// More programs times hosts than any installation this is made for. The names come from
/// whoever sends, so there has to be a limit.
const MOST: usize = 20_000;
const SAVE_EVERY: Duration = Duration::from_secs(60);
/// Somewhat more than a year: what is done once a year should not look like a gap.
const REMEMBER: chrono::Duration = chrono::Duration::days(400);

type Key = (String, String, String);

#[derive(Default)]
struct Senders {
    all: HashMap<Key, LogSender>,
    changed: HashSet<Key>,
    /// Something new was not counted, for lack of room.
    full: bool,
}

static SENDERS: LazyLock<Mutex<Senders>> = LazyLock::new(Default::default);

fn senders() -> std::sync::MutexGuard<'static, Senders> {
    SENDERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Count events that have been stored.
pub(crate) fn count(events: &[Event]) {
    senders().count(events, Utc::now());
}

impl Senders {
    fn count(&mut self, events: &[Event], now: DateTime<Utc>) {
        for event in events {
            let key = (
                event.source.to_string(),
                event.service.to_string(),
                event.host.to_string(),
            );
            if !self.all.contains_key(&key) && self.all.len() >= MOST {
                self.full = true;
                continue;
            }
            self.all
                .entry(key.clone())
                .or_insert_with(|| LogSender::new(event, now))
                .add(event, now);
            self.changed.insert(key);
        }
    }
}

/// Every sender known, and whether some were left out.
pub(crate) fn current() -> (Vec<LogSender>, bool) {
    let s = senders();
    (s.all.values().cloned().collect(), s.full)
}

/// Read what was counted before, and keep saving it from now on.
pub(crate) fn spawn(state: StateStore) {
    match state.list_log_senders() {
        Ok(saved) => {
            let mut s = senders();
            for sender in saved {
                let key = (
                    sender.source.clone(),
                    sender.service.clone(),
                    sender.host.clone(),
                );
                s.all.entry(key).or_insert(sender);
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not read what log sources have sent so far; counting afresh");
        }
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SAVE_EVERY).await;
            let state = state.clone();
            let saved = tokio::task::spawn_blocking(move || save(&state)).await;
            if let Ok(Err(e)) = saved {
                tracing::warn!(error = %e, "could not save what log sources have sent");
            }
        }
    });
}

fn save(state: &StateStore) -> garmr_core::Result<()> {
    let forget = Utc::now() - REMEMBER;
    let changed: Vec<LogSender> = {
        let mut s = senders();
        s.all.retain(|_, sender| sender.last >= forget);
        let changed = std::mem::take(&mut s.changed);
        changed
            .iter()
            .filter_map(|key| s.all.get(key).cloned())
            .collect()
    };
    if changed.is_empty() {
        return Ok(());
    }
    state.put_log_senders(&changed, forget).inspect_err(|_| {
        // They are still counted, and saved with the next ones.
        let keys = changed
            .iter()
            .map(|c| (c.source.clone(), c.service.clone(), c.host.clone()));
        senders().changed.extend(keys);
    })
}

/// A kind of system: one program from one source, on any number of hosts.
#[derive(Debug, Clone)]
pub(crate) struct System {
    pub source: String,
    pub service: String,
    pub log_type: String,
    pub hosts: usize,
    /// Hosts that have sent in the period and then stopped.
    pub silent: Vec<(String, DateTime<Utc>)>,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    pub events: u64,
    /// When each kind was last received.
    pub kinds: BTreeMap<LogKind, DateTime<Utc>>,
}

/// A host that has sent nothing for this long is pointed out.
const SILENT: chrono::Duration = chrono::Duration::hours(24);

/// The systems heard from since `from`, the ones that send the most kinds first.
pub(crate) fn systems(
    senders: &[LogSender],
    from: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Vec<System> {
    let mut systems: BTreeMap<(&str, &str), System> = BTreeMap::new();
    // A host is silent when none of its programs says anything, not when one of them
    // has nothing to say.
    let mut heard: HashMap<&str, DateTime<Utc>> = HashMap::new();
    for s in senders.iter().filter(|s| s.last >= from) {
        let host = heard.entry(&s.host).or_insert(s.last);
        *host = (*host).max(s.last);
    }
    for s in senders.iter().filter(|s| s.last >= from) {
        let system = systems
            .entry((&s.source, &s.service))
            .or_insert_with(|| System {
                source: s.source.clone(),
                service: s.service.clone(),
                log_type: s.log_type.clone(),
                hosts: 0,
                silent: Vec::new(),
                first: s.first,
                last: s.last,
                events: 0,
                kinds: BTreeMap::new(),
            });
        system.hosts += 1;
        system.events += s.events;
        system.first = system.first.min(s.first);
        system.last = system.last.max(s.last);
        if now - heard[s.host.as_str()] > SILENT {
            system.silent.push((s.host.clone(), heard[s.host.as_str()]));
        }
        for (kind, evidence) in s.kinds.iter().filter(|(_, e)| e.last >= from) {
            let last = system.kinds.entry(*kind).or_insert(evidence.last);
            *last = (*last).max(evidence.last);
        }
    }
    let mut systems: Vec<System> = systems.into_values().collect();
    for s in &mut systems {
        s.silent.sort_by_key(|(_, last)| *last);
    }
    systems.sort_by(|a, b| {
        let order = |s: &System| {
            (
                std::cmp::Reverse(s.kinds.len()),
                std::cmp::Reverse(s.events),
            )
        };
        order(a).cmp(&order(b))
    });
    systems
}

/// Whether a correlation rule reads what this sender sends, as far as can be told.
pub(crate) fn reads(rule: &garmr_correlate::Rule, sender: &garmr_correlate::Sender) -> bool {
    let system = System {
        source: sender.source.clone(),
        service: sender.service.clone(),
        log_type: sender.log_type.clone(),
        hosts: 1,
        silent: Vec::new(),
        first: Utc::now(),
        last: Utc::now(),
        events: 1,
        kinds: BTreeMap::new(),
    };
    has_logs(&RuleLogs::parse(&rule.logs), &[system]) != Some(false)
}

/// Whether a rule has any logs to read, or `None` where its `logsource` is not one of
/// those the shipped rules use.
pub(crate) fn has_logs(logs: &RuleLogs, systems: &[System]) -> Option<bool> {
    let any = |f: &dyn Fn(&System) -> bool| Some(systems.iter().any(f));
    let service = |name: &'static str| any(&move |s: &System| s.service == name);
    match (
        logs.product.as_str(),
        logs.service.as_str(),
        logs.category.as_str(),
    ) {
        (_, _, "firewall") => any(&|s| s.log_type == "firewall"),
        (_, _, "audit") => any(&|s| s.log_type == "audit"),
        ("linux", "sshd", _) => service("sshd"),
        ("linux", "sudo", _) => service("sudo"),
        ("linux", "kunai", _) => any(&|s| s.service == "kunai" || s.source == "kunai"),
        ("linux", "postgres", _) => {
            any(&|s| s.service.starts_with("postgres") || s.source.starts_with("postgres"))
        }
        // Login programs of every kind.
        ("linux", "", _) => any(&|s| {
            matches!(
                s.service.as_str(),
                "sshd" | "sudo" | "su" | "login" | "cron" | "systemd-logind" | "passwd"
            ) || s.kinds.contains_key(&LogKind::Permissions) && s.log_type == "system"
        }),
        ("azure", _, _) => service("Entra ID"),
        ("m365", _, _) => service("Microsoft 365"),
        ("windows", "security", _) => service("windows-security"),
        ("windows", "system", _) => service("windows-system"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(service: &str, host: &str, message: &str) -> Event {
        Event {
            ts: Utc::now(),
            host: host.into(),
            service: service.into(),
            source: "syslog".into(),
            environment: "e".into(),
            severity: "info".into(),
            log_type: "system".into(),
            message: message.into(),
            fields: Default::default(),
        }
    }

    const LOGIN: &str = "Accepted publickey for anna from 192.0.2.7 port 4022 ssh2";

    #[test]
    fn a_system_has_what_any_of_its_hosts_has_sent_in_the_period() {
        let now = Utc::now();
        let days = |n| now - chrono::Duration::days(n);
        let mut s = Senders::default();
        s.count(
            &[event("sshd", "old", "Failed password for anna")],
            days(50),
        );
        s.count(&[event("sshd", "a", LOGIN)], days(3));
        s.count(&[event("sshd", "b", "Connection closed")], now);
        s.count(&[event("cron", "b", "(root) CMD (true)")], days(2));
        let all: Vec<LogSender> = s.all.values().cloned().collect();

        let found = systems(&all, days(30), now);
        let sshd = &found[0];
        assert_eq!((sshd.service.as_str(), sshd.hosts), ("sshd", 2));
        assert_eq!(sshd.kinds.keys().collect::<Vec<_>>(), [&LogKind::Access]);
        // "a" has gone quiet. "b" has not, though its cron has.
        assert_eq!(sshd.silent, [("a".to_string(), days(3))]);
        assert!(found[1].silent.is_empty());
        // Over a longer time the failed attempt counts too.
        assert_eq!(systems(&all, days(60), now)[0].kinds.len(), 2);
    }

    #[test]
    fn what_was_counted_is_there_after_a_restart_and_forgotten_in_time() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateStore::open(&dir.path().join("state.redb")).unwrap();
        let now = Utc::now();
        let mut s = Senders::default();
        s.count(&[event("sshd", "a", LOGIN)], now);
        s.count(&[event("sshd", "b", LOGIN)], now - REMEMBER);
        let all: Vec<LogSender> = s.all.values().cloned().collect();
        state
            .put_log_senders(&all, now - chrono::Duration::days(1))
            .unwrap();
        let saved = state.list_log_senders().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            saved[0],
            s.all[&("syslog".into(), "sshd".into(), "a".into())]
        );
    }

    #[test]
    fn a_sender_that_makes_up_names_does_not_take_the_memory() {
        let mut s = Senders::default();
        let events: Vec<Event> = (0..MOST + 5)
            .map(|n| event("x", &n.to_string(), ""))
            .collect();
        s.count(&events, Utc::now());
        assert_eq!(s.all.len(), MOST);
        assert!(s.full);
    }

    #[test]
    fn the_logs_of_every_shipped_rule_are_known() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rules = garmr_detect::rule_metas(&root.join("rules")).unwrap();
        assert!(rules.len() > 60);
        let correlations = garmr_correlate::load_rules(&root.join("correlations"));
        assert!(correlations.len() > 10);
        let all = rules.into_iter().map(|r| (r.title, r.logs)).chain(
            correlations
                .into_iter()
                .map(|r| (r.title, RuleLogs::parse(&r.logs))),
        );
        for (title, logs) in all {
            assert_eq!(has_logs(&logs, &[]), Some(false), "{title}: {logs:?}");
        }
    }
}
