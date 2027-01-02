// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Which rows a compaction drops, and the startup sweep of what an interrupted
//! one left behind.
//!
//! The daemon compacts with [`super::merge`], file by file beside live ingest. The
//! offline commands (`garmr compact`, `garmr erase`) rebuild the whole table, which
//! takes as much free disk as the table does. Both drop rows through the same hook.

use garmr_core::{ColdArchive, Error, Event, Result, Tombstone};
use skade::arrow_array::{Array, RecordBatch, StringArray, TimestampMicrosecondArray};
use skade::iceberg::Catalog; // for `catalog().drop_table` in orphan cleanup

use crate::state::StateStore;

use super::merge::local;
use super::{place, CompactCfg};

/// Apply the erasures to the full-text index, after a rebuild has applied them
/// to the table.
///
/// After every rebuild, not only one that erased something: ingest appends a row
/// before it indexes it, so a row the rebuild removed can reach the index after
/// this. The next rebuild then has nothing to erase in the table, only here.
///
/// A failure leaves documents whose rows are gone. Repeating costs nothing, so
/// it is logged and the next compaction tries again.
pub(super) async fn erase_from_index(compact: &CompactCfg) {
    let Some(search) = &compact.search else {
        return;
    };
    let applied = match Erasures::load(&compact.state) {
        Ok(erasures) => erasures.apply_to_index(search).await,
        Err(e) => Err(e),
    };
    if let Err(e) = applied {
        tracing::error!(error = %e, "rows of an erased subject may still be in the full-text index; the next compaction tries again");
    }
}

/// Evaluates rows against the persistent erasure tombstones.
///
/// One matcher shared by the serve-path prune hook and the offline erase pass,
/// so the two can never disagree about what "matches" means — a predicate that
/// erased rows offline but let late arrivals through in serve (or vice versa)
/// would leave the store oscillating instead of converging.
pub struct TombstoneMatcher {
    /// (tombstone, precomputed fields-JSON needle for non-column fields).
    entries: Vec<(garmr_core::Tombstone, Option<String>)>,
}

impl TombstoneMatcher {
    pub fn new(tombstones: Vec<garmr_core::Tombstone>) -> Self {
        let entries = tombstones
            .into_iter()
            .map(|t| {
                let needle = t.fields_needle();
                (t, needle)
            })
            .collect();
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Does this row match any tombstone? `fields` is the serialized JSON
    /// column (None when the column is absent/null — then only column-backed
    /// predicates can match, and needle predicates keep the row: never guess a
    /// deletion).
    pub fn matches(&self, host: &str, fields: Option<&str>, ts_us: i64) -> bool {
        self.entries.iter().any(|(t, needle)| {
            if !t.covers_ts(ts_us) {
                return false;
            }
            match needle {
                None => host == t.value,
                Some(n) => fields.is_some_and(|f| f.contains(n.as_str())),
            }
        })
    }

    /// [`Self::matches`] for an event that is not read from a row, such as the copy a
    /// case keeps. Its fields are compared as ingest writes them to the row.
    pub fn matches_event(&self, event: &Event) -> bool {
        let fields = serde_json::to_string(&event.fields).ok();
        let ts_us = event.ts.timestamp_micros();
        self.matches(&event.host, fields.as_deref(), ts_us)
    }
}

/// The erasures in force: every persistent tombstone, except where a legal hold
/// outranks it.
///
/// Compaction, sealing, the offline erase pass and the full-text index all decide
/// through this, so none of them can keep or delete what another would not. Only
/// rewriting an archive does not: it refuses a held one outright.
pub struct Erasures {
    tombstones: TombstoneMatcher,
    held: Windows<()>,
}

impl Erasures {
    fn new(tombstones: Vec<Tombstone>, archives: &[ColdArchive]) -> Self {
        Self {
            tombstones: TombstoneMatcher::new(tombstones),
            held: held_windows(archives),
        }
    }

    /// Read them from the state store. An error means the holds or the
    /// tombstones are unknown, and then nothing may be erased.
    pub fn load(state: &StateStore) -> Result<Self> {
        Ok(Self::new(
            state.list_tombstones()?,
            &state.list_cold_archives()?,
        ))
    }

    /// These and one more, which the state store does not have yet.
    pub fn with(mut self, tombstone: Tombstone) -> Self {
        let needle = tombstone.fields_needle();
        self.tombstones.entries.push((tombstone, needle));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.tombstones.is_empty()
    }

    /// Do they erase `event`? The same decision as [`Self::retain`] makes about its row.
    pub fn covers(&self, event: &Event) -> bool {
        self.tombstones.matches_event(event) && !self.held.covers(event.ts.timestamp_micros())
    }

    /// Do they cover an alert with this [`garmr_core::Detection::dedup_key`], last raised
    /// at `at_secs`? The key names the host and the address or the user.
    pub(crate) fn covers_alert(&self, dedup_key: &str, at_secs: u64) -> bool {
        let at_us = (at_secs as i64).saturating_mul(1_000_000);
        let mut subjects = self.tombstones.entries.iter().map(|(t, _)| t);
        subjects.any(|t| t.covers_ts(at_us) && dedup_key.split('|').any(|part| part == t.value))
    }

    /// `batch` without the rows they erase. Without a readable `event_ts` the
    /// batch is returned whole: never guess a deletion.
    pub fn retain(&self, batch: RecordBatch) -> Result<RecordBatch> {
        if self.is_empty() {
            return Ok(batch);
        }
        let Some(ts) = batch
            .column_by_name("event_ts")
            .and_then(|c| c.as_any().downcast_ref::<TimestampMicrosecondArray>())
        else {
            return Ok(batch);
        };
        let subjects = Subjects::of(&batch);
        let keep: skade::arrow_array::BooleanArray = (0..ts.len())
            .map(|i| {
                let erased = !ts.is_null(i)
                    && subjects.match_any(&self.tombstones, i, ts.value(i))
                    && !self.held.covers(ts.value(i));
                Some(!erased)
            })
            .collect();
        datafusion::arrow::compute::filter_record_batch(&batch, &keep)
            .map_err(|e| Error::store(e.to_string()))
    }

    /// The same decision as SQL, to append to the `WHERE` clause of a query over
    /// `events`: it leaves out the rows [`Self::retain`] would drop. For copies that
    /// are built from a query and hold too little to be matched afterwards.
    pub fn sql_filter(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let erased: Vec<String> = self
            .tombstones
            .entries
            .iter()
            .map(|(t, _)| {
                let mut sql = subject_sql(t);
                if let Some(from) = t.from_us {
                    sql += &format!(" AND event_ts >= to_timestamp_micros({from})");
                }
                format!("({sql} AND event_ts < to_timestamp_micros({}))", t.end_us())
            })
            .collect();
        let held: Vec<String> = self
            .held
            .sorted
            .iter()
            .map(|(from, to, ())| {
                format!(
                    "(event_ts >= to_timestamp_micros({from}) \
                     AND event_ts < to_timestamp_micros({to}))"
                )
            })
            .collect();
        // A row without `fields` compares as NULL, which is not a match.
        format!(
            " AND NOT coalesce({} AND NOT {}, false)",
            any_of(erased),
            any_of(held)
        )
    }

    /// Delete what they erase from the full-text index, durably committed.
    pub async fn apply_to_index(&self, search: &garmr_search::SearchIndex) -> Result<()> {
        let tombstones: Vec<Tombstone> = self
            .tombstones
            .entries
            .iter()
            .map(|(t, _)| t.clone())
            .collect();
        let held: Vec<(i64, i64)> = self.held.sorted.iter().map(|w| (w.0, w.1)).collect();
        search.erase_docs(&tombstones, &held).await
    }
}

/// SQL that is true for the rows of `events` about the subject of `tombstone`,
/// whatever their time. NULL for a row without `fields`, which is not a match.
pub fn subject_sql(tombstone: &Tombstone) -> String {
    let text = |s: &str| format!("'{}'", s.replace('\'', "''"));
    match tombstone.fields_needle() {
        None => format!("host = {}", text(&tombstone.value)),
        // Not LIKE: `%`, `_` and backslashes in the needle are literal.
        Some(needle) => format!("strpos(fields, {}) > 0", text(&needle)),
    }
}

/// SQL that is true when one of `terms` is. Nested pairwise: planning recurses into
/// every level, and a plain chain of a few hundred `OR`s overflows the stack.
fn any_of(mut terms: Vec<String>) -> String {
    while terms.len() > 1 {
        terms = terms
            .chunks(2)
            .map(|pair| format!("({})", pair.join(" OR ")))
            .collect();
    }
    terms.pop().unwrap_or_else(|| "false".into())
}

/// The columns of a batch that a tombstone matches on.
struct Subjects<'a> {
    host: Option<&'a StringArray>,
    fields: Option<&'a StringArray>,
}

impl<'a> Subjects<'a> {
    fn of(batch: &'a RecordBatch) -> Self {
        let text = |name: &str| {
            batch
                .column_by_name(name)
                .and_then(|c| c.as_any().downcast_ref::<StringArray>())
        };
        Self {
            host: text("host"),
            fields: text("fields"),
        }
    }

    fn match_any(&self, tombstones: &TombstoneMatcher, i: usize, ts_us: i64) -> bool {
        if tombstones.is_empty() {
            return false;
        }
        let value = |c: Option<&'a StringArray>| c.filter(|c| !c.is_null(i)).map(|c| c.value(i));
        tombstones.matches(value(self.host).unwrap_or(""), value(self.fields), ts_us)
    }
}

/// Per-reason prune counters, so the compaction log can say WHY rows went.
///
/// "rows_pruned=120000" alone cannot distinguish routine sealed-window cleanup
/// from a class policy quietly eating a source an operator still wanted — the
/// split is what makes the log line auditable against intent.
pub(super) struct PruneStats {
    /// Rows dropped because their window is sealed into a cold archive.
    pub sealed: std::sync::atomic::AtomicU64,
    /// Rows dropped by a `[[retention.class]]` hot-window policy.
    pub class: std::sync::atomic::AtomicU64,
    /// Rows dropped because they match a persistent erasure tombstone — the
    /// late-arrival convergence half of targeted erasure.
    pub erased: std::sync::atomic::AtomicU64,
}

/// The batch filter of one compaction run.
type PruneHook = Box<dyn Fn(RecordBatch) -> skade::Result<RecordBatch> + Send + Sync>;

/// What [`build_prune_hook`] hands back.
pub(super) struct BuiltPrune {
    pub hook: PruneHook,
    /// What the hook has dropped so far, per reason.
    pub stats: std::sync::Arc<PruneStats>,
    /// The sealed archives to flip `hot_pruned` on, once every row they could hold
    /// has been through the hook.
    pub sealed_ids: Vec<String>,
    pub scope: std::sync::Arc<PruneScope>,
}

/// Everything the hook decides by, to tell whether it could drop a row of a given
/// time at all. A file is not read when it could not, nor when it was read before
/// and nothing that concerns it has changed.
#[derive(Debug, PartialEq)]
pub(super) struct PruneScope {
    /// Sealed windows, with the sources their archives left out.
    sealed: Vec<(i64, i64, Vec<String>)>,
    held: Vec<(i64, i64)>,
    tombstones: Vec<Tombstone>,
    erasures_known: bool,
    /// Per class the day before which its rows go.
    classes: Vec<(String, i64)>,
}

impl PruneScope {
    /// What could drop a row between `from` and `to`, both included. `None` when
    /// nothing can. Two scopes that answer the same drop the same rows there.
    pub fn concerning(&self, (from, to): (i64, i64)) -> Option<Concerning<'_>> {
        let found = Concerning {
            sealed: self
                .sealed
                .iter()
                .filter(|w| w.0 <= to && w.1 > from)
                .collect(),
            tombstones: self
                .tombstones
                .iter()
                .filter(|t| t.from_us.is_none_or(|start| start <= to) && t.end_us() > from)
                .collect(),
            classes: self
                .classes
                .iter()
                .filter(|(_, day)| day.saturating_mul(DAY_US).saturating_add(DAY_US) > from)
                .collect(),
            held: self
                .held
                .iter()
                .filter(|w| w.0 <= to && w.1 > from)
                .collect(),
            erasures_known: self.erasures_known,
        };
        let any =
            !(found.sealed.is_empty() && found.tombstones.is_empty() && found.classes.is_empty());
        any.then_some(found)
    }
}

/// The part of a [`PruneScope`] that concerns some span of time.
#[derive(Debug, PartialEq)]
pub(super) struct Concerning<'a> {
    sealed: Vec<&'a (i64, i64, Vec<String>)>,
    tombstones: Vec<&'a Tombstone>,
    classes: Vec<&'a (String, i64)>,
    /// A hold keeps rows that one of the above would drop, until it is released.
    held: Vec<&'a (i64, i64)>,
    erasures_known: bool,
}

const DAY_US: i64 = 86_400_000_000;

/// Build the prune hook for one compaction run, or `None` when there is nothing
/// to prune. Returns the hook, its counters, and the ids of the sealed archives
/// whose rows the rebuild removes (for the `hot_pruned` flip afterwards).
///
/// Three independent reasons compose here:
///
/// - **Sealed membership**: a row whose `event_ts` falls inside a sealed cold
///   window is dropped — the archive holds it, immutably and queryably.
///   Membership, not "below the watermark", so a pathologically late row that
///   was never archived stays hot. Membership alone is not enough, though: a
///   seal leaves class sources out, so the row also survives if its source is in
///   the archive's recorded `excluded_sources`. That record, not the current
///   config, is what counts — once a class is removed from the config nothing
///   else remembers that its rows were never archived. An archive with no record
///   (sealed before it existed) prunes nothing: its rows are kept as possible
///   duplicates rather than risked as possible only copies.
/// - **Class expiry**: a row whose `source` is listed in `[[retention.class]]`
///   and whose age exceeds that class's `hot_days` is dropped. These classes
///   are excluded from sealing, so the hot copy is the ONLY copy — which is why
///   class pruning defers to legal holds: a row inside a HELD archive's window
///   is kept even when its class says prune. A hold marks a period under
///   litigation, and destroying the only copy of in-period data because a
///   volume policy said so is indefensible. Sealed-membership pruning has no
///   such exemption — there the archive itself preserves the data, held or not —
///   apart from the rows a tombstone matches, below.
/// - **Erasure**: a row matching a persistent tombstone is dropped, whether or
///   not a class covers it. A class says how long rows are kept, not that an
///   erased subject may come back. It defers to legal holds the same way class
///   expiry does: `garmr erase` refuses to touch a held window, so a tombstone
///   placed before the hold must not do it later. It applies again once the
///   hold is released. Until then the row is not pruned as sealed either: the
///   seal leaves erased rows out, so the hot copy can be the only one.
///
/// The first two are gated on `[retention].enabled`: they are the retention
/// lifecycle, and a disabled lifecycle must not delete anything. Erasure is not.
/// An operator ordered it, and the retention switch says nothing about it.
///
/// Fails safe throughout: an unreadable manifest, a missing `event_ts` column,
/// an unexpected column type, or an unknown source where the archive left some
/// out keeps rows rather than guessing.
pub(super) fn build_prune_hook(compact: &CompactCfg) -> Option<BuiltPrune> {
    use std::sync::atomic::Ordering;

    // Needed for the legal holds even when nothing else here is enabled.
    let archives = match compact.state.list_cold_archives() {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, "cold manifest unreadable; compacting without pruning");
            return None;
        }
    };
    let (erasures, erasures_known) = match compact.state.list_tombstones() {
        Ok(t) => (Erasures::new(t, &archives), true),
        Err(e) => {
            // Fail SAFE for the erasure direction too: an unreadable tombstone
            // table must not silently disable convergence forever, but this one
            // compaction keeps rows rather than guessing. The next run retries.
            tracing::warn!(error = %e, "tombstones unreadable; this compaction will not erase");
            (Erasures::new(Vec::new(), &archives), false)
        }
    };
    // What the retention lifecycle may prune by: nothing while it is disabled.
    let (archives, classes) = if compact.prune_sealed {
        (archives, compact.classes.as_slice())
    } else {
        (Vec::new(), Default::default())
    };
    // Only an archive that recorded what it left out can license a prune. The
    // others are left out of `sealed_ids` too: their rows stay, so flipping
    // `hot_pruned` on them would be false.
    let mut sealed: Vec<(i64, i64, Vec<String>)> = Vec::with_capacity(archives.len());
    let mut sealed_ids: Vec<String> = Vec::new();
    let mut unrecorded = 0usize;
    for a in &archives {
        let Some(excluded) = &a.excluded_sources else {
            unrecorded += usize::from(!a.hot_pruned);
            continue;
        };
        sealed.push((a.start_us, a.end_us, excluded.clone()));
        if !a.hot_pruned {
            sealed_ids.push(a.id.clone());
        }
    }
    let sealed = Windows::new(sealed);
    if unrecorded > 0 {
        tracing::info!(
            unrecorded_windows = unrecorded,
            "keeping the hot rows of windows sealed before archives recorded their excluded sources"
        );
    }

    // source -> prune-before cutoff (µs). hot_days floors at 1 so a zero can
    // never race ingest and prune rows moments after they arrive.
    let now_us = chrono::Utc::now().timestamp_micros();
    let class_cutoffs: std::collections::HashMap<String, i64> = classes
        .iter()
        .map(|c| {
            let days = i64::from(c.hot_days.max(1));
            (c.source.clone(), now_us - days * DAY_US)
        })
        .collect();

    if sealed.is_empty() && class_cutoffs.is_empty() && erasures.is_empty() {
        return None;
    }

    let mut class_days: Vec<(String, i64)> = class_cutoffs
        .iter()
        .map(|(source, cutoff)| (source.clone(), cutoff.div_euclid(DAY_US)))
        .collect();
    class_days.sort();
    let scope = std::sync::Arc::new(PruneScope {
        sealed: sealed.sorted.clone(),
        held: erasures.held.sorted.iter().map(|w| (w.0, w.1)).collect(),
        tombstones: erasures
            .tombstones
            .entries
            .iter()
            .map(|(t, _)| t.clone())
            .collect(),
        erasures_known,
        classes: class_days,
    });

    let stats = std::sync::Arc::new(PruneStats {
        sealed: std::sync::atomic::AtomicU64::new(0),
        class: std::sync::atomic::AtomicU64::new(0),
        erased: std::sync::atomic::AtomicU64::new(0),
    });
    let hook_stats = stats.clone();
    let hook = move |batch: RecordBatch| -> skade::Result<RecordBatch> {
        let Some(col) = batch.column_by_name("event_ts") else {
            return Ok(batch);
        };
        let Some(ts) = col.as_any().downcast_ref::<TimestampMicrosecondArray>() else {
            return Ok(batch);
        };
        // Without a readable source column there is no class pruning, and
        // sealed pruning only from archives that left nothing out.
        let src = batch
            .column_by_name("source")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>());
        let subjects = Subjects::of(&batch);
        let mut sealed_n = 0u64;
        let mut class_n = 0u64;
        let mut erased_n = 0u64;
        let keep: skade::arrow_array::BooleanArray = (0..ts.len())
            .map(|i| {
                if ts.is_null(i) {
                    return Some(true); // no timestamp — never guess a deletion
                }
                let us = ts.value(i);
                let source = src.filter(|s| !s.is_null(i)).map(|s| s.value(i));
                // A hold exempts a row from class expiry and from erasure: what
                // either would drop there can be the only copy.
                let held = erasures.held.covers(us);
                let erased = || subjects.match_any(&erasures.tombstones, i, us);
                // The seal left erased rows out, so under a hold the hot copy of one
                // can be the only one. With the erasures unknown, any row could be.
                let only_copy = held && (!erasures_known || erased());
                // Class membership is decided FIRST, and a class row is never
                // pruned as sealed. Class rows are excluded from sealing, so a
                // sealed window's archive does not contain them — pruning one by
                // sealed-membership would destroy the only copy while the flag on
                // the archive claims it is preserved. (An archive sealed BEFORE
                // the class was configured does hold them; the cost of this
                // ordering there is a duplicate row kept hot until the class
                // window passes — keeping too long, never destroying.)
                if let Some(cutoff) = source.and_then(|s| class_cutoffs.get(s)) {
                    if us < *cutoff && !held {
                        class_n += 1;
                        return Some(false);
                    }
                } else if archive_can_hold(&sealed, us, source) && !only_copy {
                    sealed_n += 1;
                    return Some(false);
                }
                // Erasure tombstones LAST, and for class rows too: whatever got
                // this far would otherwise survive, so the erased counter names
                // exactly the late arrivals convergence exists for.
                if !held && erased() {
                    erased_n += 1;
                    return Some(false);
                }
                Some(true)
            })
            .collect();
        hook_stats.sealed.fetch_add(sealed_n, Ordering::Relaxed);
        hook_stats.class.fetch_add(class_n, Ordering::Relaxed);
        hook_stats.erased.fetch_add(erased_n, Ordering::Relaxed);
        datafusion::arrow::compute::filter_record_batch(&batch, &keep)
            .map_err(|e| skade::SkadeError::other(e.to_string()))
    };
    Some(BuiltPrune {
        hook: Box::new(hook),
        stats,
        sealed_ids,
        scope,
    })
}

/// Half-open time windows, each with something attached, and a lookup of every
/// one that covers an instant.
///
/// Every one, because windows can overlap: garmr no longer seals overlapping
/// archives, but a `window_days` change used to, and those manifests are still
/// out there. Looking only at the window that starts last would miss a large
/// window around a small one — and a missed hold deletes an only copy.
struct Windows<T> {
    /// `(start, end, attached)`, by start.
    sorted: Vec<(i64, i64, T)>,
    /// The latest end among `sorted[..=i]`: where walking back can stop, which
    /// without overlaps is after one step.
    reach: Vec<i64>,
}

impl<T> Windows<T> {
    fn new(mut windows: Vec<(i64, i64, T)>) -> Self {
        windows.sort_by_key(|w| (w.0, w.1));
        let reach = windows
            .iter()
            .scan(i64::MIN, |max, w| {
                *max = w.1.max(*max);
                Some(*max)
            })
            .collect();
        Self {
            sorted: windows,
            reach,
        }
    }

    fn is_empty(&self) -> bool {
        self.sorted.is_empty()
    }

    fn covering(&self, us: i64) -> impl Iterator<Item = &T> {
        let started = self.sorted.partition_point(|w| w.0 <= us);
        (0..started)
            .rev()
            .take_while(move |&i| us < self.reach[i])
            .filter(move |&i| us < self.sorted[i].1)
            .map(move |i| &self.sorted[i].2)
    }

    fn covers(&self, us: i64) -> bool {
        self.covering(us).next().is_some()
    }
}

/// The windows under legal hold.
fn held_windows(archives: &[garmr_core::ColdArchive]) -> Windows<()> {
    Windows::new(
        archives
            .iter()
            .filter(|a| a.legal_hold)
            .map(|a| (a.start_us, a.end_us, ()))
            .collect(),
    )
}

/// Is `us` inside a sealed window whose archive can contain a row of `source`?
/// Each window carries the sources its archive was told to leave out.
///
/// An unknown source counts as left out as soon as the archive left anything out
/// — which is also what the seal does with it: `source NOT IN (…)` is not true
/// for a NULL.
fn archive_can_hold(sealed: &Windows<Vec<String>>, us: i64, source: Option<&str>) -> bool {
    sealed.covering(us).any(|excluded| {
        excluded.is_empty() || source.is_some_and(|s| !excluded.iter().any(|e| e == s))
    })
}

/// A scratch name is `<name>__c` + DIGITS ONLY — the digit check keeps a future
/// legitimate table that merely shares the prefix (say `events__cold`) from
/// being destroyed at every startup.
fn is_scratch(candidate: &str, scratch_prefix: &str) -> bool {
    candidate
        .strip_prefix(scratch_prefix)
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Drop leftover compaction scratch tables (`<name>__c<stamp>`) and remove data
/// directories orphaned by a crash mid-compaction. Never touches the live
/// table's current data dir. Runs at startup, before serving — no in-flight
/// readers exist yet, so it deletes without a grace window.
///
/// Directories are deleted only if the live table is in this warehouse too. If it is
/// not, what is here may be the only copy of the events that this node has.
pub(super) async fn cleanup_orphans(wh: &skade::Warehouse, name: &str) -> Result<()> {
    let scratch_prefix = format!("{name}__c");
    // 1. Drop scratch table catalog entries (a swap on success removes them; a
    //    surviving one means a pre-swap crash — the live table is authoritative).
    for ident in wh.table_idents().await.map_err(Error::store)? {
        if is_scratch(ident.name(), &scratch_prefix) {
            if let Err(e) = wh.catalog().drop_table(&ident).await {
                tracing::warn!(table = %ident.name(), error = %e, "dropping scratch table failed");
            } else {
                tracing::info!(table = %ident.name(), "dropped leftover compaction scratch table");
            }
        }
    }
    // 2. Remove sibling data dirs for `name` that aren't the live table's dir
    //    (retired originals + scratch dirs whose table we just dropped).
    let live = wh.table(name).await.map_err(Error::store)?;
    if place::check(&live, wh.root()).is_err() {
        return Ok(());
    }
    let live_dir = local(live.inner().metadata().location()).filter(|dir| dir.is_dir());
    let Some(live_dir) = live_dir else {
        return Ok(());
    };
    let ns_dir = wh.root().join("warehouse").join(skade::DEFAULT_NAMESPACE);
    let Ok(entries) = std::fs::read_dir(&ns_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let fname = entry.file_name();
        let fname = fname.to_string_lossy();
        let is_this_table = fname == name || is_scratch(&fname, &scratch_prefix);
        // Only remove a dir we can positively distinguish from the live one.
        if is_this_table && !place::same(&path, &live_dir) {
            tracing::info!(dir = %path.display(), "removing orphaned compaction data dir");
            let _ = std::fs::remove_dir_all(&path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StateStore;
    use skade::arrow_array::ArrayRef;
    use std::sync::Arc;

    fn tmp_state() -> StateStore {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "garmr-compact-test-{}-{}.redb",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&p);
        StateStore::open(&p).unwrap()
    }

    fn cfg_with(
        state: StateStore,
        classes: Vec<garmr_core::RetentionClass>,
    ) -> super::super::CompactCfg {
        super::super::CompactCfg {
            threshold: 8,
            gc_grace: std::time::Duration::ZERO,
            prune_sealed: true,
            state,
            search: None,
            classes,
        }
    }

    fn batch(rows: &[(i64, &str)]) -> RecordBatch {
        let schema = Arc::new(skade::arrow_schema::Schema::new(vec![
            skade::arrow_schema::Field::new(
                "event_ts",
                skade::arrow_schema::DataType::Timestamp(
                    skade::arrow_schema::TimeUnit::Microsecond,
                    None,
                ),
                true,
            ),
            skade::arrow_schema::Field::new("source", skade::arrow_schema::DataType::Utf8, true),
        ]));
        let ts: TimestampMicrosecondArray = rows.iter().map(|(t, _)| Some(*t)).collect();
        let src: StringArray = rows.iter().map(|(_, s)| Some(*s)).collect();
        RecordBatch::try_new(
            schema,
            vec![Arc::new(ts) as ArrayRef, Arc::new(src) as ArrayRef],
        )
        .unwrap()
    }

    fn arc_at(id: &str, start_us: i64, end_us: i64, held: bool) -> garmr_core::ColdArchive {
        garmr_core::ColdArchive {
            id: id.into(),
            kind: "plain".into(),
            file: format!("{id}.parquet"),
            start_us,
            end_us,
            rows: 1,
            bytes_in: 1,
            bytes_out: 1,
            checksum: "c".into(),
            hot_pruned: false,
            sealed_at: chrono::Utc::now(),
            legal_hold: held,
            excluded_sources: Some(Vec::new()),
        }
    }

    fn kunai_10d() -> Vec<garmr_core::RetentionClass> {
        vec![garmr_core::RetentionClass {
            source: "kunai".into(),
            hot_days: 10,
        }]
    }

    #[test]
    fn class_rows_past_their_hot_window_prune_and_other_sources_stay() {
        // The acceptance line: 10-day-old kunai rows pruned, journald retained.
        let now = chrono::Utc::now().timestamp_micros();
        let cfg = cfg_with(tmp_state(), kunai_10d());
        let BuiltPrune { hook, stats, .. } = build_prune_hook(&cfg).expect("hook builds");

        let out = hook(batch(&[
            (now - 12 * DAY_US, "kunai"),    // past the class window — pruned
            (now - 12 * DAY_US, "journald"), // same age, unlisted source — kept
            (now - 2 * DAY_US, "kunai"),     // young class row — kept
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 2, "only the aged kunai row goes");
        assert_eq!(stats.class.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(stats.sealed.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn a_legal_hold_keeps_class_rows_that_would_otherwise_prune() {
        // Class rows are never archived, so inside a held window the hot copy is
        // the ONLY copy — a volume policy must not destroy it during litigation.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        // A HELD archive covering [now-15d, now-11d): the aged kunai row falls
        // inside it. (An unheld sealed row of the same window WOULD prune —
        // that is the next assertion.)
        state
            .put_cold_archive(&arc_at("held", now - 15 * DAY_US, now - 11 * DAY_US, true))
            .unwrap();
        let cfg = cfg_with(state, kunai_10d());
        let BuiltPrune { hook, stats, .. } = build_prune_hook(&cfg).expect("hook builds");

        let out = hook(batch(&[
            (now - 12 * DAY_US, "kunai"), // in the held window — KEPT
            (now - 20 * DAY_US, "kunai"), // outside it — pruned by class
            (now - 12 * DAY_US, "journald"), // sealed-membership still applies:
                                          // the archive preserves it — pruned
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 1, "only the held kunai row survives");
        assert_eq!(stats.class.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(stats.sealed.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn per_reason_counters_split_sealed_from_class() {
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        state
            .put_cold_archive(&arc_at("w", now - 30 * DAY_US, now - 20 * DAY_US, false))
            .unwrap();
        let cfg = cfg_with(state, kunai_10d());
        let BuiltPrune {
            hook,
            stats,
            sealed_ids,
            ..
        } = build_prune_hook(&cfg).expect("hook builds");
        assert_eq!(
            sealed_ids,
            vec!["w".to_string()],
            "flip candidates reported"
        );

        let out = hook(batch(&[
            (now - 25 * DAY_US, "journald"), // sealed window — the archive holds it
            (now - 25 * DAY_US, "kunai"),    // class row IN a sealed window: the
            // archive does NOT hold it (classes
            // are excluded at seal), so it is
            // counted as a CLASS prune
            (now - 12 * DAY_US, "kunai"), // class expiry
            (now - DAY_US, "journald"),   // kept
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 1);
        assert_eq!(stats.sealed.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(stats.class.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn a_removed_class_keeps_the_rows_its_archives_left_out() {
        // The config no longer mentions kunai; only the archive's own record
        // says its rows were never sealed. Held or not makes no difference: a
        // held window's kunai rows are just as much the only copy.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        for (id, from, to, held) in [("free", 40, 30, false), ("held", 30, 20, true)] {
            let mut a = arc_at(id, now - from * DAY_US, now - to * DAY_US, held);
            a.excluded_sources = Some(vec!["kunai".into()]);
            state.put_cold_archive(&a).unwrap();
        }
        let cfg = cfg_with(state, Vec::new());
        let BuiltPrune {
            hook,
            stats,
            sealed_ids,
            ..
        } = build_prune_hook(&cfg).expect("hook builds");
        assert_eq!(sealed_ids.len(), 2, "the archived rows do leave hot");

        let out = hook(batch(&[
            (now - 35 * DAY_US, "kunai"),    // never archived — kept
            (now - 25 * DAY_US, "kunai"),    // never archived, held — kept
            (now - 35 * DAY_US, "journald"), // archived — pruned
            (now - 25 * DAY_US, "journald"), // archived — pruned
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 2, "both kunai rows survive");
        assert_eq!(stats.sealed.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn an_archive_with_no_exclusion_record_prunes_nothing() {
        // Sealed by a version that did not record exclusions: any source might
        // be missing from it, so every row stays and `hot_pruned` stays false.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        let mut old = arc_at("old", now - 40 * DAY_US, now - 30 * DAY_US, false);
        old.excluded_sources = None;
        state.put_cold_archive(&old).unwrap();
        state
            .put_cold_archive(&arc_at("new", now - 30 * DAY_US, now - 20 * DAY_US, false))
            .unwrap();
        let cfg = cfg_with(state, Vec::new());
        let BuiltPrune {
            hook,
            stats,
            sealed_ids,
            ..
        } = build_prune_hook(&cfg).expect("hook builds");
        assert_eq!(sealed_ids, vec!["new".to_string()]);

        let out = hook(batch(&[
            (now - 35 * DAY_US, "journald"), // unrecorded window — kept
            (now - 25 * DAY_US, "journald"), // recorded window — pruned
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 1);
        assert_eq!(stats.sealed.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn an_unknown_source_is_pruned_only_if_nothing_was_left_out() {
        let window = |excluded: &[&str]| {
            Windows::new(vec![(
                10,
                20,
                excluded.iter().map(|s| s.to_string()).collect(),
            )])
        };
        assert!(archive_can_hold(&window(&[]), 10, None));
        assert!(!archive_can_hold(&window(&["kunai"]), 10, None));
        assert!(archive_can_hold(&window(&["kunai"]), 10, Some("auth")));
        assert!(!archive_can_hold(&window(&["kunai"]), 10, Some("kunai")));
        // The range stays half-open.
        assert!(!archive_can_hold(&window(&[]), 9, Some("auth")));
        assert!(!archive_can_hold(&window(&[]), 20, Some("auth")));
    }

    #[test]
    fn overlapping_windows_are_all_considered() {
        // Changing `window_days` used to leave a large window around smaller
        // ones. The one that starts last before a row is then not the only one
        // that can cover it — and missing a held window deletes an only copy.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        for (id, from, to, held) in [
            ("held-week", 47, 40, true),
            ("held-day", 46, 45, true),
            ("week", 37, 30, false),
            ("day", 36, 35, false),
        ] {
            state
                .put_cold_archive(&arc_at(id, now - from * DAY_US, now - to * DAY_US, held))
                .unwrap();
        }
        let cfg = cfg_with(state, kunai_10d());
        let BuiltPrune { hook, stats, .. } = build_prune_hook(&cfg).expect("hook builds");

        let out = hook(batch(&[
            (now - 42 * DAY_US, "kunai"),    // held by the week only — kept
            (now - 32 * DAY_US, "journald"), // archived by the week only — pruned
            (now - 38 * DAY_US, "journald"), // between the weeks — kept
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 2);
        assert_eq!(stats.class.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(stats.sealed.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    /// Like [`batch`], with a host per row for tombstones to match on.
    fn batch_from(rows: &[(i64, &str, &str)]) -> RecordBatch {
        let plain: Vec<(i64, &str)> = rows.iter().map(|r| (r.0, r.1)).collect();
        let plain = batch(&plain);
        let mut fields = plain.schema().fields().to_vec();
        fields.push(Arc::new(skade::arrow_schema::Field::new(
            "host",
            skade::arrow_schema::DataType::Utf8,
            true,
        )));
        let hosts: StringArray = rows.iter().map(|r| Some(r.2)).collect();
        let mut columns = plain.columns().to_vec();
        columns.push(Arc::new(hosts));
        RecordBatch::try_new(Arc::new(skade::arrow_schema::Schema::new(fields)), columns).unwrap()
    }

    fn erase_host(state: &StateStore, host: &str) {
        state
            .put_tombstone(&garmr_core::Tombstone {
                id: format!("erase-{host}"),
                field: garmr_core::EraseField::Host,
                value: host.into(),
                from_us: None,
                to_us: None,
                placed_at: chrono::Utc::now(),
                reason: "test".into(),
            })
            .unwrap();
    }

    #[test]
    fn a_tombstone_erases_class_rows_too() {
        // A class decides how long rows are kept, not whether an erased subject
        // may come back: a late class row goes at the next compaction, not
        // `hot_days` later.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        erase_host(&state, "victim");
        state
            .put_cold_archive(&arc_at("w", now - 40 * DAY_US, now - 30 * DAY_US, false))
            .unwrap();
        let cfg = cfg_with(state, kunai_10d());
        let BuiltPrune { hook, stats, .. } = build_prune_hook(&cfg).expect("hook builds");

        let out = hook(batch_from(&[
            (now - DAY_US, "kunai", "victim"),      // inside hot_days — erased
            (now - DAY_US, "journald", "victim"),   // erased, as before
            (now - DAY_US, "kunai", "other"),       // not the subject — kept
            (now - DAY_US, "journald", "other"),    // not the subject — kept
            (now - 12 * DAY_US, "kunai", "victim"), // expired by class anyway
            (now - 35 * DAY_US, "journald", "victim"), // archived anyway
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 2, "only the other host's rows remain");
        // The erased counter names only rows nothing else would have removed.
        let n = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            (n(&stats.erased), n(&stats.class), n(&stats.sealed)),
            (2, 1, 1)
        );
    }

    #[test]
    fn a_legal_hold_outranks_a_tombstone_until_it_is_released() {
        // `garmr erase` refuses to touch a held window, so a tombstone placed
        // before the hold must not do it either. That goes for every row that
        // can be the only copy: of a class, of a removed class, or in a window
        // whose archive has no record of what it left out.
        let now = chrono::Utc::now().timestamp_micros();
        let long_class = garmr_core::RetentionClass {
            source: "kunai".into(),
            hot_days: 90,
        };
        for classes in [vec![long_class], Vec::new()] {
            let state = tmp_state();
            erase_host(&state, "victim");
            let mut recorded = arc_at("recorded", now - 40 * DAY_US, now - 30 * DAY_US, true);
            recorded.excluded_sources = Some(vec!["kunai".into()]);
            state.put_cold_archive(&recorded).unwrap();
            let mut old = arc_at("old", now - 50 * DAY_US, now - 40 * DAY_US, true);
            old.excluded_sources = None;
            state.put_cold_archive(&old).unwrap();

            let rows = batch_from(&[
                (now - 35 * DAY_US, "kunai", "victim"), // held, never archived
                (now - 45 * DAY_US, "journald", "victim"), // held, maybe archived
                (now - 20 * DAY_US, "kunai", "victim"), // not held — erased
            ]);
            let with_hold = cfg_with(state.clone(), classes.clone());
            let BuiltPrune { hook, stats, .. } = build_prune_hook(&with_hold).expect("hook builds");
            assert_eq!(hook(rows.clone()).unwrap().num_rows(), 2, "{classes:?}");
            assert_eq!(stats.erased.load(std::sync::atomic::Ordering::Relaxed), 1);

            for id in ["recorded", "old"] {
                state.set_cold_legal_hold(id, false).unwrap();
            }
            let BuiltPrune { hook, .. } = build_prune_hook(&with_hold).expect("hook builds");
            assert_eq!(
                hook(rows).unwrap().num_rows(),
                0,
                "released: the tombstone applies again ({classes:?})"
            );
        }
    }

    #[tokio::test]
    async fn the_sql_filter_leaves_out_exactly_the_rows_a_rebuild_drops() {
        use garmr_core::EraseField::{Host, SrcIp, User};
        let now = chrono::Utc::now().timestamp_micros();
        let at = |days: i64| now - days * DAY_US;
        let tombstone = |field, value: &str, from_us, to_us| Tombstone {
            id: format!("erase-{value}"),
            field,
            value: value.into(),
            from_us,
            to_us,
            placed_at: chrono::Utc::now(),
            reason: "test".into(),
        };
        let mut tombstones = vec![
            tombstone(Host, "o'brien", None, None),
            tombstone(User, r"CORP\b_b", None, None),
            tombstone(SrcIp, "203.0.113.7", Some(at(10)), Some(at(5))),
        ];
        // Years of requests and holds must still make a query that can be planned.
        tombstones.extend((0..500).map(|i| tombstone(User, &format!("gone-{i}"), None, None)));
        let mut archives = vec![
            arc_at("held", at(30), at(20), true),
            arc_at("free", at(40), at(30), false),
        ];
        archives.extend((100..600).map(|d| arc_at("old", at(d + 1), at(d), true)));
        let erasures = Erasures::new(tombstones, &archives);

        let bob = r#"{"user":"CORP\\b_b"}"#;
        let ip = r#"{"src_ip":"203.0.113.7"}"#;
        // (time, host, fields, kept)
        let rows = [
            (at(1), "o'brien", None, false),
            (at(25), "o'brien", None, true),  // held
            (at(30), "o'brien", None, true),  // the hold includes its start
            (at(20), "o'brien", None, false), // and not its end
            (at(35), "o'brien", None, false), // archived, not held
            (at(1), "web", Some(bob), false),
            (at(1), "web", Some(r#"{"user":"CORP\\bxb"}"#), true), // `_` is literal
            (at(1), "web", Some(r#"{"user":"gone-499"}"#), false),
            (at(4), "web", Some(ip), true), // after the bounds
            (at(5), "web", Some(ip), true),
            (at(7), "web", Some(ip), false),
            (at(10), "web", Some(ip), false),
            (at(11), "web", Some(ip), true), // before the bounds
            (at(7), "web", None, true),
            (at(-1), "o'brien", None, true), // after the erasure
            (at(-1), "web", Some(bob), true),
        ];
        let named: Vec<(i64, &str, &str)> = rows.iter().map(|r| (r.0, "s", r.1)).collect();
        let named = batch_from(&named);
        let mut schema = named.schema().fields().to_vec();
        schema.push(Arc::new(skade::arrow_schema::Field::new(
            "fields",
            skade::arrow_schema::DataType::Utf8,
            true,
        )));
        let mut columns = named.columns().to_vec();
        columns.push(Arc::new(rows.iter().map(|r| r.2).collect::<StringArray>()));
        let table =
            RecordBatch::try_new(Arc::new(skade::arrow_schema::Schema::new(schema)), columns)
                .unwrap();

        let context = datafusion::prelude::SessionContext::new();
        context.register_batch("events", table.clone()).unwrap();
        let sql = format!("SELECT * FROM events WHERE true{}", erasures.sql_filter());
        let selected = context.sql(&sql).await.unwrap().collect().await.unwrap();
        let selected =
            datafusion::arrow::compute::concat_batches(&table.schema(), &selected).unwrap();

        let kept: Vec<i64> = rows.iter().filter(|r| r.3).map(|r| r.0).collect();
        let times = |b: &RecordBatch| -> Vec<i64> {
            let ts = b.column(0).as_any();
            let ts = ts.downcast_ref::<TimestampMicrosecondArray>().unwrap();
            ts.values().to_vec()
        };
        assert_eq!(times(&selected), kept);
        assert_eq!(selected, erasures.retain(table).unwrap());
    }

    #[test]
    fn unreadable_erasures_never_cost_a_held_row_its_only_copy() {
        // Unreadable, they cannot tell which rows the seal left out of the archive.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        erase_host(&state, "victim");
        for (id, from, to, held) in [("free", 40, 30, false), ("held", 30, 20, true)] {
            state
                .put_cold_archive(&arc_at(id, now - from * DAY_US, now - to * DAY_US, held))
                .unwrap();
        }
        let cfg = cfg_with(state.clone(), Vec::new());
        let held_rows = || {
            let BuiltPrune { hook, .. } = build_prune_hook(&cfg).unwrap();
            let out = hook(batch_from(&[
                (now - 25 * DAY_US, "journald", "victim"),
                (now - 25 * DAY_US, "journald", "other"),
                (now - 35 * DAY_US, "journald", "other"), // archived, not held
            ]));
            out.unwrap().num_rows()
        };
        assert_eq!(held_rows(), 1, "the erased row");
        state.put_unreadable_tombstone();
        assert!(state.list_tombstones().is_err());
        assert_eq!(held_rows(), 2, "either could be the only copy");
    }

    #[test]
    fn an_erasure_does_not_depend_on_the_retention_switch() {
        // An operator ordered the erasure; whether aged data also moves to cold
        // storage is a separate choice, and it is off by default. Nothing else
        // may be deleted with it off: not sealed rows, not expired class rows.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        erase_host(&state, "victim");
        for (id, from, to, held) in [("free", 40, 30, false), ("held", 30, 20, true)] {
            state
                .put_cold_archive(&arc_at(id, now - from * DAY_US, now - to * DAY_US, held))
                .unwrap();
        }
        let mut cfg = cfg_with(state, kunai_10d());
        cfg.prune_sealed = false;
        let BuiltPrune {
            hook,
            stats,
            sealed_ids,
            ..
        } = build_prune_hook(&cfg).expect("tombstones still apply");
        assert!(sealed_ids.is_empty(), "no archived row is pruned");

        let out = hook(batch_from(&[
            (now - DAY_US, "journald", "victim"),      // erased
            (now - 12 * DAY_US, "kunai", "victim"),    // erased
            (now - 35 * DAY_US, "journald", "victim"), // sealed window — erased
            (now - 25 * DAY_US, "journald", "victim"), // held — kept
            (now - 12 * DAY_US, "kunai", "other"),     // expired class — kept
            (now - 35 * DAY_US, "journald", "other"),  // archived — kept
        ]))
        .unwrap();
        assert_eq!(out.num_rows(), 3);
        let n = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            (n(&stats.erased), n(&stats.class), n(&stats.sealed)),
            (3, 0, 0)
        );
    }

    /// A file is read when something that concerns its time has changed, and only
    /// then.
    #[test]
    fn a_scope_tells_what_concerns_a_span_of_time() {
        let archive = |from: i64, to: i64| (from * DAY_US, to * DAY_US, Vec::<String>::new());
        let empty = || PruneScope {
            sealed: vec![],
            held: vec![],
            tombstones: vec![],
            erasures_known: true,
            classes: vec![],
        };
        let day = |d: i64| (d * DAY_US, (d + 1) * DAY_US - 1);
        let sealed = |windows: Vec<(i64, i64, Vec<String>)>| PruneScope {
            sealed: windows,
            ..empty()
        };

        assert_eq!(empty().concerning(day(3)), None);
        let before = sealed(vec![archive(0, 7)]);
        let after = sealed(vec![archive(0, 7), archive(7, 14)]);
        assert!(before.concerning(day(6)).is_some());
        assert_eq!(before.concerning(day(7)), None, "the end is not included");
        assert_eq!(before.concerning(day(6)), after.concerning(day(6)));
        assert_ne!(before.concerning(day(7)), after.concerning(day(7)));
        assert!(after.concerning((i64::MIN, i64::MAX)).is_some(), "unknown");

        // A hold alone drops nothing, but releasing it brings an erasure back.
        let mut held = empty();
        held.held = vec![(0, 7 * DAY_US)];
        assert_eq!(held.concerning(day(3)), None);
        held.sealed = vec![archive(0, 7)];
        assert_ne!(before.concerning(day(3)), held.concerning(day(3)));

        // A class is due again every day, and only for what is old enough.
        let class = |day| PruneScope {
            classes: vec![("proxy".into(), day)],
            ..empty()
        };
        assert_eq!(class(10).concerning(day(11)), None);
        assert!(class(10).concerning(day(10)).is_some());
        assert_ne!(class(10).concerning(day(9)), class(11).concerning(day(9)));
    }

    #[test]
    fn without_retention_enabled_nothing_ever_prunes() {
        // Class policies live under [retention]; a disabled lifecycle deletes
        // nothing, however the classes are configured and whatever is sealed.
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        state
            .put_cold_archive(&arc_at("w", now - 40 * DAY_US, now - 30 * DAY_US, false))
            .unwrap();
        let mut cfg = cfg_with(state, kunai_10d());
        cfg.prune_sealed = false;
        assert!(build_prune_hook(&cfg).is_none());
    }

    #[test]
    fn marking_hot_pruned_flips_only_the_named_archives() {
        let now = chrono::Utc::now().timestamp_micros();
        let state = tmp_state();
        state
            .put_cold_archive(&arc_at("a", now - 30 * DAY_US, now - 20 * DAY_US, false))
            .unwrap();
        state
            .put_cold_archive(&arc_at("b", now - 20 * DAY_US, now - 10 * DAY_US, false))
            .unwrap();
        state
            .mark_cold_archives_hot_pruned(&["a".to_string(), "missing".to_string()])
            .unwrap();
        let arcs = state.list_cold_archives().unwrap();
        let by_id = |id: &str| arcs.iter().find(|x| x.id == id).unwrap();
        assert!(by_id("a").hot_pruned, "named archive flipped");
        assert!(!by_id("b").hot_pruned, "unnamed archive untouched");
    }
}
