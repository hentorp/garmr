// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Incident reports to an authority, keyed by id. None is ever deleted: that one
//! was withdrawn, by whom and why, is part of the record.

use garmr_core::{Error, IncidentReport, Result};
use redb::ReadableTable;

use super::{StateStore, INCIDENT_REPORTS};

impl StateStore {
    pub fn put_incident_report(&self, report: &IncidentReport) -> Result<()> {
        let bytes = serde_json::to_vec(report).map_err(Error::store)?;
        let wtx = self.db.begin_write().map_err(Error::store)?;
        wtx.open_table(INCIDENT_REPORTS)
            .map_err(Error::store)?
            .insert(report.id.as_str(), bytes.as_slice())
            .map_err(Error::store)?;
        wtx.commit().map_err(Error::store)
    }

    pub fn get_incident_report(&self, id: &str) -> Result<Option<IncidentReport>> {
        let rtx = self.db.begin_read().map_err(Error::store)?;
        let t = rtx.open_table(INCIDENT_REPORTS).map_err(Error::store)?;
        t.get(id)
            .map_err(Error::store)?
            .map(|v| serde_json::from_slice(v.value()).map_err(Error::store))
            .transpose()
    }

    /// Every report, the newest first.
    pub fn list_incident_reports(&self) -> Result<Vec<IncidentReport>> {
        let rtx = self.db.begin_read().map_err(Error::store)?;
        let t = rtx.open_table(INCIDENT_REPORTS).map_err(Error::store)?;
        let mut reports = Vec::new();
        for row in t.iter().map_err(Error::store)? {
            let (_, v) = row.map_err(Error::store)?;
            reports
                .push(serde_json::from_slice::<IncidentReport>(v.value()).map_err(Error::store)?);
        }
        reports.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        Ok(reports)
    }

    /// Change a report in one transaction, so that two people working on it lose
    /// nothing of each other's. Returns it as it is now, or `None` if there is none
    /// with that id. `f` says whether it changed anything.
    pub fn mutate_incident_report(
        &self,
        id: &str,
        f: impl FnOnce(&mut IncidentReport) -> bool,
    ) -> Result<Option<IncidentReport>> {
        let wtx = self.db.begin_write().map_err(Error::store)?;
        let report;
        {
            let mut t = wtx.open_table(INCIDENT_REPORTS).map_err(Error::store)?;
            let Some(raw) = t.get(id).map_err(Error::store)? else {
                return Ok(None);
            };
            let mut r: IncidentReport =
                serde_json::from_slice(raw.value()).map_err(Error::store)?;
            drop(raw);
            if f(&mut r) {
                let bytes = serde_json::to_vec(&r).map_err(Error::store)?;
                t.insert(id, bytes.as_slice()).map_err(Error::store)?;
            }
            report = r;
        }
        wtx.commit().map_err(Error::store)?;
        Ok(Some(report))
    }
}
