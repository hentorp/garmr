// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What an erasure does to the state store: the cases and the findings keep copies of
//! events, and the records about a case say more about them.

use std::collections::{BTreeSet, HashSet};

use chrono::{DateTime, Utc};
use garmr_core::{
    ActionProposal, AgentPrediction, AnalystDecision, Case, Error, Event, FalseNegativeRecord,
    FeedbackRecord, IncidentOutcome, MistakeRecord, Result, SecurityFinding,
};
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle, WriteTransaction};
use serde::{de::DeserializeOwned, Serialize};

use super::{
    StateStore, ACTIONS, CASES, DECISIONS, FALSE_NEGATIVES, FEEDBACK_REC, FINDINGS,
    INCIDENT_OUTCOMES, MISTAKES, PREDICTIONS, SUPPRESSION,
};
use crate::Erasures;

/// What [`StateStore::redact_copies`] did.
pub struct Redacted {
    /// The ids of the cases it emptied.
    pub cases: BTreeSet<String>,
    /// How many findings it deleted.
    pub findings: u64,
    /// The records, as `table/key`, that cannot be read. Each may be about one of the
    /// cases, and then it still says what it said.
    pub unreadable: Vec<String>,
}

impl StateStore {
    /// What keeps a copy of an event that `about` picks: the ids of the cases, and the
    /// number of findings. `about` gets `None` for a row that cannot be read. Nobody can
    /// say what such a row holds, so a certificate has to count it.
    pub fn event_copies(
        &self,
        about: impl Fn(Option<&Event>) -> bool,
    ) -> Result<(Vec<String>, usize)> {
        let rtx = self.db.begin_read().map_err(Error::store)?;
        let mut cases = Vec::new();
        let t = rtx.open_table(CASES).map_err(Error::store)?;
        for row in t.iter().map_err(Error::store)? {
            let (id, v) = row.map_err(Error::store)?;
            let case = serde_json::from_slice::<Case>(v.value()).ok();
            if about(case.as_ref().map(|c| &c.trigger.event)) {
                cases.push(id.value().to_string());
            }
        }
        let mut findings = 0;
        let t = rtx.open_table(FINDINGS).map_err(Error::store)?;
        for row in t.iter().map_err(Error::store)? {
            let (_, v) = row.map_err(Error::store)?;
            let finding = serde_json::from_slice::<SecurityFinding>(v.value()).ok();
            findings += usize::from(about(finding.as_ref().map(|f| &f.event)));
        }
        Ok((cases, findings))
    }

    /// Empty every case whose event `erasures` cover, with the records about it, and
    /// delete the findings about such events. In one transaction: no case is left
    /// half-emptied.
    ///
    /// A finding is deleted and not emptied, because it holds no decision. `erasure_id`
    /// is what the cases give as the reason.
    pub fn redact_copies(
        &self,
        erasures: &Erasures,
        erasure_id: &str,
        at: DateTime<Utc>,
    ) -> Result<Redacted> {
        let wtx = self.db.begin_write().map_err(Error::store)?;

        let mut cases = BTreeSet::new();
        let mut alerts = HashSet::new();
        // Not reported here if it cannot be read: `event_copies` does that.
        redact_rows(
            &wtx,
            CASES,
            |case: &Case| {
                let erased = erasures.covers(&case.trigger.event);
                if erased {
                    cases.insert(case.id.clone());
                    alerts.insert(case.dedup_key.clone());
                }
                erased
            },
            |case| case.redact(erasure_id, at),
        )?;

        let erased = |case_id: Option<&str>| case_id.is_some_and(|id| cases.contains(id));
        let mut predictions = HashSet::new();
        let mut unreadable = redact_rows(
            &wtx,
            PREDICTIONS,
            |p| {
                let about = erased(Some(&p.case_id));
                if about {
                    predictions.insert(p.prediction_id.clone());
                }
                about
            },
            AgentPrediction::redact,
        )?;
        unreadable.extend(redact_rows(
            &wtx,
            DECISIONS,
            |d| erased(Some(&d.case_id)),
            AnalystDecision::redact,
        )?);
        unreadable.extend(redact_rows(
            &wtx,
            INCIDENT_OUTCOMES,
            |o| erased(o.case_id.as_deref()),
            IncidentOutcome::redact,
        )?);
        unreadable.extend(redact_rows(
            &wtx,
            FEEDBACK_REC,
            // Feedback can name the prediction and not the case.
            |f| {
                let prediction = f.prediction_id.as_ref();
                erased(f.case_id.as_deref()) || prediction.is_some_and(|p| predictions.contains(p))
            },
            FeedbackRecord::redact,
        )?);
        unreadable.extend(redact_rows(
            &wtx,
            FALSE_NEGATIVES,
            |f| erased(f.case_id.as_deref()),
            FalseNegativeRecord::redact,
        )?);
        unreadable.extend(redact_rows(
            &wtx,
            MISTAKES,
            |m| erased(m.case_id.as_deref()),
            MistakeRecord::redact,
        )?);
        unreadable.extend(redact_rows(
            &wtx,
            ACTIONS,
            |a| erased(Some(&a.case_id)),
            ActionProposal::redact,
        )?);

        let findings;
        {
            let mut t = wtx.open_table(FINDINGS).map_err(Error::store)?;
            let before = t.len().map_err(Error::store)?;
            t.retain(|_, v| {
                let finding = serde_json::from_slice::<SecurityFinding>(v);
                !finding.is_ok_and(|f| erasures.covers(&f.event))
            })
            .map_err(Error::store)?;
            findings = before - t.len().map_err(Error::store)?;

            // When each alert was last raised. Left behind, it would also hold back an
            // alert about what the subject does next. The case can have been pruned
            // since, so the key is compared on its own as well.
            let mut t = wtx.open_table(SUPPRESSION).map_err(Error::store)?;
            t.retain(|key, at| !alerts.contains(key) && !erasures.covers_alert(key, at))
                .map_err(Error::store)?;
        }
        wtx.commit().map_err(Error::store)?;
        Ok(Redacted {
            cases,
            findings,
            unreadable,
        })
    }
}

/// Let `redact` change every row of `table` that `about` picks. Returns the rows that
/// cannot be read, as `table/key`. They stay as they are.
fn redact_rows<T: Serialize + DeserializeOwned>(
    wtx: &WriteTransaction,
    table: TableDefinition<&str, &[u8]>,
    mut about: impl FnMut(&T) -> bool,
    redact: impl Fn(&mut T),
) -> Result<Vec<String>> {
    let mut t = wtx.open_table(table).map_err(Error::store)?;
    let mut redacted = Vec::new();
    let mut unreadable = Vec::new();
    for row in t.iter().map_err(Error::store)? {
        let (key, v) = row.map_err(Error::store)?;
        let key = key.value();
        match serde_json::from_slice::<T>(v.value()) {
            Ok(mut row) if about(&row) => {
                redact(&mut row);
                let bytes = serde_json::to_vec(&row).map_err(Error::store)?;
                redacted.push((key.to_string(), bytes));
            }
            Ok(_) => {}
            Err(_) => unreadable.push(format!("{}/{key}", table.name())),
        }
    }
    for (key, bytes) in redacted {
        t.insert(key.as_str(), bytes.as_slice())
            .map_err(Error::store)?;
    }
    Ok(unreadable)
}
