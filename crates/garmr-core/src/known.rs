// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Notes about known activity: "rule R from address S is the approved scanner".
//!
//! Most of what fills a case queue is work somebody does on purpose. A note says
//! so once, in the words of the person who answers for it, and the cases it covers
//! are read last from then on.
//!
//! A note is narrow on purpose, because an attacker who works from the noted
//! address gains from it: it names one rule AND one source address, it expires, it
//! has an owner, and it only ever moves a case to the end of the suggested order.
//! The case still opens, is still counted, and can still escalate.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Case;

/// The longest a note can last. Who scans what, and from where, changes.
pub const KNOWN_ACTIVITY_MAX_DAYS: i64 = 180;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownActivity {
    pub id: String,
    /// The rule, by exact id.
    pub rule_id: String,
    /// The source address, exactly as the events carry it.
    pub source: String,
    /// What the activity is.
    pub reason: String,
    /// Who answers for it: the person to ask when it looks wrong.
    pub owner: String,
    /// The signed-in person who wrote the note.
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl KnownActivity {
    pub fn covers(&self, case: &Case, now: DateTime<Utc>) -> bool {
        now < self.expires_at
            && case.trigger.rule_id == self.rule_id
            && case.trigger.event.src_ip() == Some(self.source.as_str())
    }

    /// The note in one line, for the person who meets it in the queue.
    pub fn describe(&self) -> String {
        format!(
            "Known activity: {} ({}, until {})",
            self.reason,
            self.owner,
            self.expires_at.format("%Y-%m-%d")
        )
    }
}
