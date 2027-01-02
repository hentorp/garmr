// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What each program on each host has sent ([`LogSender`]).

use chrono::{DateTime, Utc};
use garmr_core::coverage::LogSender;
use garmr_core::{Error, Result};
use redb::ReadableTable;

use super::{StateStore, LOG_SENDERS};

/// None of the three can hold a line break: the names are labels.
fn key(sender: &LogSender) -> String {
    format!("{}\n{}\n{}", sender.source, sender.service, sender.host)
}

impl StateStore {
    /// Store these as they are now, and forget those not heard from since `forget`.
    pub fn put_log_senders(&self, senders: &[LogSender], forget: DateTime<Utc>) -> Result<()> {
        let wtx = self.db.begin_write().map_err(Error::store)?;
        {
            let mut table = wtx.open_table(LOG_SENDERS).map_err(Error::store)?;
            for sender in senders {
                let bytes = serde_json::to_vec(sender).map_err(Error::store)?;
                table
                    .insert(key(sender).as_str(), bytes.as_slice())
                    .map_err(Error::store)?;
            }
            table
                .retain(|_, v| {
                    serde_json::from_slice::<LogSender>(v).is_ok_and(|s| s.last >= forget)
                })
                .map_err(Error::store)?;
        }
        wtx.commit().map_err(Error::store)
    }

    pub fn list_log_senders(&self) -> Result<Vec<LogSender>> {
        let rtx = self.db.begin_read().map_err(Error::store)?;
        let table = rtx.open_table(LOG_SENDERS).map_err(Error::store)?;
        let mut senders = Vec::new();
        for row in table.iter().map_err(Error::store)? {
            let (_, v) = row.map_err(Error::store)?;
            senders.push(serde_json::from_slice(v.value()).map_err(Error::store)?);
        }
        Ok(senders)
    }
}
