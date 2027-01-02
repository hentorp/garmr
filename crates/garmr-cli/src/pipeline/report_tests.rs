// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The reminders about reports to an authority.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use garmr_core::{IncidentReport, Reminder, ReportTemplate};

use super::*;

/// A channel that can be down, and keeps what it got.
#[derive(Default)]
struct Channel {
    up: Mutex<bool>,
    got: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl garmr_agent::AlertSink for Channel {
    fn name(&self) -> &'static str {
        "test"
    }
    fn escalations_only(&self) -> bool {
        true
    }
    async fn deliver(&self, n: &garmr_agent::Notification) -> garmr_core::Result<()> {
        if !*self.up.lock().unwrap() {
            return Err(garmr_core::Error::Agent("down".into()));
        }
        self.got
            .lock()
            .unwrap()
            .push(format!("{}\n{}", n.subject, n.body));
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reminder_waits_for_a_channel_that_takes_it_and_is_given_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg: garmr_core::Config =
        toml::from_str(include_str!("../../../../garmr.example.toml")).unwrap();
    cfg.store.warehouse_dir = dir.path().join("warehouse");
    cfg.store.state_db = dir.path().join("state.redb");
    cfg.store.search_dir = dir.path().join("search");
    let store = Store::open(&cfg).await.unwrap();
    let now = Utc::now();
    let template = ReportTemplate::load(None).unwrap().remove(0);
    store
        .state
        .put_incident_report(&IncidentReport {
            id: "r1".into(),
            case_id: "c1".into(),
            template,
            known_at: now,
            created_by: "anna".into(),
            created_at: now,
            updated_at: now,
            answers: BTreeMap::new(),
            sent: BTreeMap::new(),
            reminded: BTreeMap::new(),
            withdrawn: None,
        })
        .unwrap();
    let channel = Arc::new(Channel::default());
    let notifier = garmr_agent::Notifier::new(None, vec![channel.clone()], Default::default());
    let at = |hours| now + chrono::Duration::hours(hours);
    let given = || {
        store
            .state
            .get_incident_report("r1")
            .unwrap()
            .unwrap()
            .reminded
    };

    remind_of_reports(&store, &notifier, at(1)).await.unwrap();
    assert!(given().is_empty(), "a day is left");
    remind_of_reports(&store, &notifier, at(20)).await.unwrap();
    assert!(
        given().is_empty(),
        "the channel is down, so nobody was told"
    );
    *channel.up.lock().unwrap() = true;
    for _ in 0..3 {
        remind_of_reports(&store, &notifier, at(20)).await.unwrap();
    }
    assert_eq!(given()["early"], Reminder::Soon);
    remind_of_reports(&store, &notifier, at(25)).await.unwrap();
    assert_eq!(given()["early"], Reminder::Overdue);
    let got = channel.got.lock().unwrap();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[0].contains("is due in 4 hours") && got[0].contains("NCSC"));
    assert!(got[1].contains("is overdue"));
}
