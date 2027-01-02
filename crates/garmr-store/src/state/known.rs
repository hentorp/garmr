// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Notes about known activity, keyed by id. Expired notes stay until somebody
//! removes them: "who said this was fine, and until when" is asked afterwards.

use garmr_core::{Error, KnownActivity, Result};
use redb::ReadableTable;

use super::{StateStore, KNOWN_ACTIVITY};

impl StateStore {
    pub fn put_known_activity(&self, note: &KnownActivity) -> Result<()> {
        let bytes = serde_json::to_vec(note).map_err(Error::store)?;
        let wtx = self.db.begin_write().map_err(Error::store)?;
        wtx.open_table(KNOWN_ACTIVITY)
            .map_err(Error::store)?
            .insert(note.id.as_str(), bytes.as_slice())
            .map_err(Error::store)?;
        wtx.commit().map_err(Error::store)
    }

    /// Every note, the one that expires last first.
    pub fn list_known_activity(&self) -> Result<Vec<KnownActivity>> {
        let rtx = self.db.begin_read().map_err(Error::store)?;
        let t = rtx.open_table(KNOWN_ACTIVITY).map_err(Error::store)?;
        let mut notes = Vec::new();
        for row in t.iter().map_err(Error::store)? {
            let (_, v) = row.map_err(Error::store)?;
            notes.push(serde_json::from_slice::<KnownActivity>(v.value()).map_err(Error::store)?);
        }
        notes.sort_by_key(|n| std::cmp::Reverse(n.expires_at));
        Ok(notes)
    }

    /// Remove a note. Returns it, or `None` if there is none with that id.
    pub fn remove_known_activity(&self, id: &str) -> Result<Option<KnownActivity>> {
        let wtx = self.db.begin_write().map_err(Error::store)?;
        let removed = wtx
            .open_table(KNOWN_ACTIVITY)
            .map_err(Error::store)?
            .remove(id)
            .map_err(Error::store)?
            .map(|v| serde_json::from_slice(v.value()).map_err(Error::store))
            .transpose()?;
        wtx.commit().map_err(Error::store)?;
        Ok(removed)
    }
}
