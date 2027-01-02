// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What kind of security event a log line is evidence of.
//!
//! Regulations and standards do not ask for log sources but for kinds of events: failed
//! attempts to get in, use of administrator rights, changed permissions. The kinds here
//! are those of the Swedish regulation MCFFS 2026:11, chapter 4, section 21, which are
//! much the same as in ISO 27002 (8.15) and the guidance to NIS2.
//!
//! This answers "has this system ever sent one", so an event is counted only when it is
//! clear what it is. One that is not understood is left out: a gap that is not there is
//! looked into and found to be none, a gap that is hidden is not.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::app_audit::{AuditRecord, Outcome, QueryType};
use crate::Event;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    /// Somebody was kept out, or tried and failed.
    DeniedAccess,
    /// Somebody got in.
    Access,
    /// Administrator rights were used.
    Administration,
    /// A system or a security function was set up differently.
    Configuration,
    /// Somebody was given other rights, or an account.
    Permissions,
    /// Data was read or changed by a named user.
    DataAccess,
}

impl LogKind {
    pub const ALL: [LogKind; 6] = [
        LogKind::DeniedAccess,
        LogKind::Access,
        LogKind::Administration,
        LogKind::Configuration,
        LogKind::Permissions,
        LogKind::DataAccess,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LogKind::DeniedAccess => "denied_access",
            LogKind::Access => "access",
            LogKind::Administration => "administration",
            LogKind::Configuration => "configuration",
            LogKind::Permissions => "permissions",
            LogKind::DataAccess => "data_access",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LogKind::DeniedAccess => "Denied access and failed attempts",
            LogKind::Access => "Access to systems",
            LogKind::Administration => "Use of administrator rights",
            LogKind::Configuration => "Changed configuration",
            LogKind::Permissions => "Changed permissions and accounts",
            LogKind::DataAccess => "Access to protected data",
        }
    }
}

/// What one program on one host has sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSender {
    pub source: String,
    pub service: String,
    pub host: String,
    pub log_type: String,
    /// When garmr received something from it, first and last.
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    pub events: u64,
    /// The evidence among them.
    #[serde(default)]
    pub kinds: BTreeMap<LogKind, Evidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub events: u64,
    pub last: DateTime<Utc>,
}

impl LogSender {
    pub fn new(event: &Event, now: DateTime<Utc>) -> Self {
        Self {
            source: event.source.to_string(),
            service: event.service.to_string(),
            host: event.host.to_string(),
            log_type: event.log_type.to_string(),
            first: now,
            last: now,
            events: 0,
            kinds: BTreeMap::new(),
        }
    }

    pub fn add(&mut self, event: &Event, now: DateTime<Utc>) {
        self.events += 1;
        self.last = now;
        for kind in kinds(event) {
            let seen = self.kinds.entry(kind).or_insert(Evidence {
                events: 0,
                last: now,
            });
            seen.events += 1;
            seen.last = now;
        }
    }
}

/// The kinds an event is evidence of. Most are of none.
pub fn kinds(event: &Event) -> Vec<LogKind> {
    let mut kinds = by_fields(event);
    if kinds.is_empty() && AuditRecord::is_audit_event(event) {
        kinds = by_access_record(event);
    }
    if kinds.is_empty() {
        kinds.extend(by_program(event));
    }
    kinds
}

/// As garmr's own parsers name it.
fn by_fields(event: &Event) -> Vec<LogKind> {
    let Some(what) = event.field("event_type") else {
        return Vec::new();
    };
    let failed = event.field("outcome") == Some("failure");
    let succeeded = event.field("outcome") == Some("success");
    match what {
        "logon"
        | "sign_in"
        | "vpn_login"
        | "aaa_login"
        | "credential_validation"
        | "kerberos_preauth" => match (failed, succeeded) {
            (true, _) => vec![LogKind::DeniedAccess],
            (_, true) => vec![LogKind::Access],
            _ => Vec::new(),
        },
        "admin_login" if failed => vec![LogKind::DeniedAccess],
        "admin_login" => vec![LogKind::Access, LogKind::Administration],
        "account_lockout" => vec![LogKind::DeniedAccess],
        "traffic" if event.field("action") == Some("deny") => vec![LogKind::DeniedAccess],
        "admin_command" => vec![LogKind::Administration],
        "config_change"
        | "service_installed"
        | "scheduled_task_created"
        | "log_cleared"
        | "conditional_access_changed" => vec![LogKind::Configuration],
        "user_created"
        | "group_member_added"
        | "role_member_added"
        | "mailbox_permission_added"
        | "app_consent"
        | "mfa_removed" => vec![LogKind::Permissions],
        _ => Vec::new(),
    }
}

/// A database or an application that says who did what to which record.
fn by_access_record(event: &Event) -> Vec<LogKind> {
    let record = AuditRecord::from_event(event);
    if record.actor_id().is_empty() {
        return Vec::new();
    }
    if matches!(record.action.outcome, Outcome::Denied | Outcome::Failure) {
        return vec![LogKind::DeniedAccess];
    }
    let query = record.action.query_type.unwrap_or_default();
    if query.is_privilege() || record.action.privilege_operation {
        vec![LogKind::Permissions]
    } else if query.is_ddl() {
        vec![LogKind::Configuration]
    } else if matches!(
        query,
        QueryType::Select
            | QueryType::Insert
            | QueryType::Update
            | QueryType::Delete
            | QueryType::Copy
    ) {
        vec![LogKind::DataAccess]
    } else {
        Vec::new()
    }
}

/// Programs on Linux, by what they write.
fn by_program(event: &Event) -> Option<LogKind> {
    let message = event.message.as_str();
    let has = |words: &[&str]| words.iter().any(|w| message.contains(w));
    Some(match event.service.as_str() {
        "sshd" if message.starts_with("Accepted ") => LogKind::Access,
        "sshd"
            if has(&[
                "Failed ",
                "Invalid user ",
                "authentication failure",
                "maximum authentication attempts exceeded",
            ]) =>
        {
            LogKind::DeniedAccess
        }
        "sshd" if has(&["Received SIGHUP"]) => LogKind::Configuration,
        "sudo"
            if has(&[
                "incorrect password",
                "NOT in sudoers",
                "command not allowed",
            ]) =>
        {
            LogKind::DeniedAccess
        }
        "sudo" if has(&["COMMAND="]) => LogKind::Administration,
        "su" if has(&["FAILED SU", "authentication failure"]) => LogKind::DeniedAccess,
        "su" if has(&["session opened for user root"]) => LogKind::Administration,
        "useradd" | "userdel" | "usermod" | "groupadd" | "groupdel" | "groupmod" | "gpasswd"
        | "passwd" | "chpasswd" | "chage" => LogKind::Permissions,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(service: &str, message: &str, fields: &[(&str, &str)]) -> Event {
        Event {
            ts: chrono::Utc::now(),
            host: "h".into(),
            service: service.into(),
            source: "s".into(),
            environment: "e".into(),
            severity: "info".into(),
            log_type: "system".into(),
            message: message.into(),
            fields: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn linux_programs_are_read_by_what_they_write() {
        for (service, message, kind) in [
            (
                "sshd",
                "Accepted publickey for anna from 192.0.2.7 port 4022 ssh2",
                Some(LogKind::Access),
            ),
            (
                "sshd",
                "Failed password for invalid user oracle from 192.0.2.7 port 4022 ssh2",
                Some(LogKind::DeniedAccess),
            ),
            (
                "sudo",
                "anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update",
                Some(LogKind::Administration),
            ),
            (
                "sudo",
                "bo : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
                Some(LogKind::DeniedAccess),
            ),
            (
                "usermod",
                "add 'bo' to group 'sudo'",
                Some(LogKind::Permissions),
            ),
            ("cron", "(root) CMD (run-parts /etc/cron.hourly)", None),
            // What somebody typed as a user name does not make it an access.
            ("nginx", "Accepted publickey for root", None),
        ] {
            assert_eq!(
                kinds(&event(service, message, &[])),
                kind.into_iter().collect::<Vec<_>>(),
                "{service}: {message}"
            );
        }
    }

    #[test]
    fn a_sign_in_counts_as_what_came_of_it() {
        let what = ("event_type", "sign_in");
        for (outcome, kind) in [
            (vec![what, ("outcome", "success")], Some(LogKind::Access)),
            (
                vec![what, ("outcome", "failure")],
                Some(LogKind::DeniedAccess),
            ),
            // It did not say, so it is no evidence of either.
            (vec![what], None),
        ] {
            assert_eq!(
                kinds(&event("Entra ID", "{}", &outcome)),
                kind.into_iter().collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn a_database_statement_is_data_permissions_or_configuration() {
        let statement = |action| {
            kinds(&event(
                "postgres",
                "",
                &[
                    ("actor_id", "anna"),
                    ("object_type", "table"),
                    ("object_id", "patients"),
                    ("action", action),
                    ("query_type", action),
                ],
            ))
        };
        assert_eq!(statement("select"), [LogKind::DataAccess]);
        assert_eq!(statement("grant"), [LogKind::Permissions]);
        assert_eq!(statement("alter"), [LogKind::Configuration]);
    }
}
