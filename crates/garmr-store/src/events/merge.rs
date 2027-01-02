// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Compaction beside a live writer.
//!
//! Every commit writes one small data file, and a query has to open all of them.
//! So they are merged, and rows that have been archived or erased are dropped on
//! the way ([`super::compaction`] decides which).
//!
//! Only files that need it are rewritten. Rebuilding the whole table instead
//! costs as much disk as the table already takes and rewrites every event each
//! time, which ends with a store that can no longer be compacted at all: each
//! attempt takes longer than it takes ingest to make the next one due. Here the
//! cost follows what has come in since the last pass, not what is stored.
//!
//! A pass reads and writes on its own; only the commits go through the writer
//! actor ([`Swap`]), so appends wait for a commit and never for a rewrite.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures::{StreamExt, TryStreamExt};
use garmr_core::{Error, Result};
use skade::arrow_array::RecordBatch;
use skade::iceberg::arrow::{ArrowReaderBuilder, ArrowReaderOptions};
use skade::iceberg::scan::FileScanTask;
use skade::iceberg::spec::{Datum, ManifestContentType, PrimitiveLiteral};
use tokio::sync::{mpsc, oneshot};

use crate::schema::T_EVENTS;

use super::compaction::{build_prune_hook, erase_from_index, BuiltPrune, PruneScope};
use super::CompactCfg;

/// Decoded rows that go into one file. They are held in memory until the file is
/// written, and compress to something like a tenth of this.
const FILE_MEMORY: usize = 512 << 20;
/// A file this large is not merged any further.
const FULL_BYTES: u64 = 128 << 20;
/// Below this, a file is merged whatever the others weigh.
const TINY_BYTES: u64 = 1 << 20;
/// Marks a file that was closed because it reached [`FILE_MEMORY`], however small
/// it compressed: merging it again would only produce it again. The number is
/// Iceberg's own for "not sorted", which is also what these files are.
const FULL_MARK: i32 = 0;

/// Snapshots kept listed. garmr reads only the newest; the others let a torn
/// commit be rolled back.
const KEEP_SNAPSHOTS: usize = 8;
/// Commits between two rounds of [`tidy_metadata`].
const TIDY_EVERY: usize = 64;

/// A commit a pass asks the writer actor to make: `remove` is replaced by `files`.
pub(super) struct Swap {
    remove: Vec<String>,
    files: skade::StagedRewrite,
    /// Whether `files` holds fewer rows than `remove` did.
    drops_rows: bool,
    done: oneshot::Sender<Result<()>>,
}

impl Swap {
    /// Make the commit. The replaced files are deleted after `grace`, when the
    /// queries that started on them are done.
    pub(super) async fn commit(self, events: &mut skade::Table, grace: Duration) {
        let result = if self.drops_rows {
            events.commit_overwrite(&self.remove, self.files).await
        } else {
            events.commit_rewrite(&self.remove, self.files).await
        };
        if result.is_ok() {
            let retired: Vec<PathBuf> = self.remove.iter().filter_map(|p| local(p)).collect();
            tokio::spawn(async move {
                tokio::time::sleep(grace).await;
                remove_files(retired).await;
            });
        }
        let _ = self.done.send(result.map_err(Error::store));
    }
}

/// One live data file.
#[derive(Debug, Clone, PartialEq)]
struct LiveFile {
    path: String,
    bytes: u64,
    rows: u64,
    /// Files were written in this order, which is roughly the order of events.
    sequence: i64,
    /// The earliest and latest `event_ts` in it, in microseconds. As wide as
    /// possible where the file does not say.
    range: (i64, i64),
    full: bool,
}

/// What one pass did.
#[derive(Debug, Default)]
struct Report {
    files_before: usize,
    files_rewritten: usize,
    rows_rewritten: u64,
    rows_dropped: u64,
}

/// Runs the passes, and remembers between them what has been checked.
pub(super) struct Merger {
    wh: Arc<skade::Warehouse>,
    compact: CompactCfg,
    swaps: mpsc::Sender<Swap>,
    /// What each file's rows were last held against. A file is read again only
    /// when something that could concern its rows has changed since.
    checked: HashMap<String, Arc<PruneScope>>,
}

impl Merger {
    pub(super) fn new(
        wh: Arc<skade::Warehouse>,
        compact: CompactCfg,
        swaps: mpsc::Sender<Swap>,
    ) -> Self {
        Self {
            wh,
            compact,
            swaps,
            checked: HashMap::new(),
        }
    }

    /// One pass. Returns whether it succeeded; what it had committed before it
    /// failed stays, so the next attempt has less to do.
    pub(super) async fn run(&mut self) -> bool {
        let started = std::time::Instant::now();
        let runs = &garmr_core::metrics::registry().compaction_runs_total;
        match self.pass().await {
            Ok(report) => {
                tracing::info!(
                    files_before = report.files_before,
                    files_rewritten = report.files_rewritten,
                    rows_rewritten = report.rows_rewritten,
                    rows_dropped = report.rows_dropped,
                    seconds = started.elapsed().as_secs(),
                    "compacted the events table"
                );
                runs.inc(&[("outcome", "ok")]);
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "compaction failed; trying again later");
                runs.inc(&[("outcome", "failed")]);
                false
            }
        }
    }

    async fn pass(&mut self) -> Result<Report> {
        let mut table = self.wh.table(T_EVENTS).await.map_err(Error::store)?;
        // Compressed, and with the bloom filter on `event_id`.
        table.set_write_props(crate::schema::events_compact_write_props());
        let files = live_files(&table).await?;
        let mut tasks = scan_tasks(&table).await?;
        let prune = build_prune_hook(&self.compact).map(|mut prune| {
            // The same scope as last time is kept once, not once per pass.
            let same = self.checked.values().find(|s| ***s == *prune.scope);
            if let Some(same) = same.cloned() {
                prune.scope = same;
            }
            prune
        });
        let paths: HashSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
        self.checked.retain(|path, _| paths.contains(path.as_str()));

        let mut report = Report {
            files_before: files.len(),
            ..Default::default()
        };
        let merge = to_merge(&files);
        // A file that is not merged is read only if it may hold rows to drop.
        let merged: HashSet<&str> = merge.iter().map(|f| f.path.as_str()).collect();
        let groups: Vec<Vec<&LiveFile>> = files
            .iter()
            .filter(|f| !merged.contains(f.path.as_str()))
            .filter(|f| prune.as_ref().is_some_and(|p| self.is_due(f, &p.scope)))
            .map(|f| vec![f])
            .chain((!merge.is_empty()).then_some(merge.clone()))
            .collect();
        for group in groups {
            let group_tasks = group
                .iter()
                .map(|f| {
                    tasks.remove(&f.path).ok_or_else(|| {
                        Error::store(format!("{} is live but not in the scan", f.path))
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            self.rewrite(&table, &group, group_tasks, prune.as_ref(), &mut report)
                .await?;
        }

        if let Some(prune) = &prune {
            let count = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
            if report.rows_dropped > 0 {
                tracing::info!(
                    archived = count(&prune.stats.sealed),
                    expired = count(&prune.stats.class),
                    erased = count(&prune.stats.erased),
                    "compaction dropped rows from the hot store"
                );
            }
            // Every file that could hold a row of these windows has now been held
            // against them, so what `hot_pruned` claims about them is true.
            if !prune.sealed_ids.is_empty() {
                let marked = self
                    .compact
                    .state
                    .mark_cold_archives_hot_pruned(&prune.sealed_ids);
                if let Err(e) = marked {
                    tracing::warn!(error = %e, "could not record hot_pruned on sealed archives");
                }
            }
        }
        erase_from_index(&self.compact).await;
        Ok(report)
    }

    /// Could `file` hold rows to drop that it was not already checked for?
    fn is_due(&self, file: &LiveFile, scope: &PruneScope) -> bool {
        let now = scope.concerning(file.range);
        now.is_some()
            && now
                != self
                    .checked
                    .get(&file.path)
                    .and_then(|s| s.concerning(file.range))
    }

    /// Replace `files` by new ones with the rows that stay. A single file with
    /// nothing to drop is left alone.
    async fn rewrite(
        &mut self,
        table: &skade::Table,
        files: &[&LiveFile],
        tasks: Vec<FileScanTask>,
        prune: Option<&BuiltPrune>,
        report: &mut Report,
    ) -> Result<()> {
        let mut out = Output::new(table);
        let (mut read, mut kept) = (0u64, 0u64);
        let mut rows = read_files(table, tasks)?;
        while let Some(batch) = rows.try_next().await.map_err(Error::store)? {
            read += batch.num_rows() as u64;
            let batch = match prune {
                Some(p) => (p.hook)(batch).map_err(Error::store)?,
                None => batch,
            };
            kept += batch.num_rows() as u64;
            if let Err(e) = out.push(batch).await {
                out.discard().await;
                return Err(e);
            }
        }
        // The one thing that must never happen is that files are replaced by less
        // than what they held.
        let expected: u64 = files.iter().map(|f| f.rows).sum();
        if read != expected {
            out.discard().await;
            return Err(Error::store(format!(
                "read {read} rows where {expected} are recorded; keeping the files as they are"
            )));
        }
        let mark = |checked: &mut HashMap<String, Arc<PruneScope>>, path: String| {
            if let Some(p) = prune {
                checked.insert(path, p.scope.clone());
            }
        };
        if files.len() == 1 && kept == read {
            out.discard().await;
            mark(&mut self.checked, files[0].path.clone());
            return Ok(());
        }

        let staged = out.finish().await?;
        let written = staged.paths();
        if staged.rows != kept {
            remove_files(written.iter().filter_map(|p| local(p)).collect()).await;
            return Err(Error::store(format!(
                "wrote {} rows where {kept} should stay; keeping the files as they are",
                staged.rows
            )));
        }
        let (done, committed) = oneshot::channel();
        let gone = || Error::store("the events writer is gone");
        self.swaps
            .send(Swap {
                remove: files.iter().map(|f| f.path.clone()).collect(),
                files: staged,
                drops_rows: kept < read,
                done,
            })
            .await
            .map_err(|_| gone())?;
        // Whether a commit that answers with an error took effect is not known
        // here, so its files are left for the sweep at the next start.
        committed.await.map_err(|_| gone())??;
        for path in written {
            mark(&mut self.checked, path);
        }
        report.files_rewritten += files.len();
        report.rows_rewritten += kept;
        report.rows_dropped += read - kept;
        Ok(())
    }
}

/// The files to merge into one. Small ones always; a larger one once the others
/// together weigh half as much, so that a row is rewritten a handful of times on
/// its way into a full file and not once per pass.
fn to_merge(files: &[LiveFile]) -> Vec<&LiveFile> {
    let mut open: Vec<&LiveFile> = files.iter().filter(|f| !f.full).collect();
    open.sort_by_key(|f| f.bytes);
    let mut sum = 0;
    let mut merge: Vec<&LiveFile> = open
        .into_iter()
        .take_while(|f| {
            let take = f.bytes <= TINY_BYTES.max(2 * sum);
            sum += f.bytes;
            take
        })
        .collect();
    if merge.len() < 2 {
        return Vec::new();
    }
    merge.sort_by_key(|f| f.sequence);
    merge
}

/// New files under construction: rows are collected until they fill one.
struct Output<'a> {
    table: &'a skade::Table,
    batches: Vec<RecordBatch>,
    bytes: usize,
    staged: Option<skade::StagedRewrite>,
}

impl<'a> Output<'a> {
    fn new(table: &'a skade::Table) -> Self {
        Self {
            table,
            batches: Vec::new(),
            bytes: 0,
            staged: None,
        }
    }

    async fn push(&mut self, batch: RecordBatch) -> Result<()> {
        if batch.num_rows() == 0 {
            return Ok(());
        }
        self.bytes += batch.get_array_memory_size();
        self.batches.push(batch);
        if self.bytes >= FILE_MEMORY {
            self.write(Some(FULL_MARK)).await?;
        }
        Ok(())
    }

    async fn write(&mut self, mark: Option<i32>) -> Result<()> {
        self.bytes = 0;
        let rows = std::mem::take(&mut self.batches);
        // No rows, no file: what remains of a file whose rows are all gone.
        let files = if rows.is_empty() { vec![] } else { vec![rows] };
        let staged = self
            .table
            .write_rewrite_files(files, mark)
            .await
            .map_err(Error::store)?;
        match &mut self.staged {
            Some(all) => all.extend(staged),
            None => self.staged = Some(staged),
        }
        Ok(())
    }

    async fn finish(mut self) -> Result<skade::StagedRewrite> {
        if let Err(e) = self.write(None).await {
            self.discard().await;
            return Err(e);
        }
        self.staged
            .ok_or_else(|| Error::store("nothing was written"))
    }

    async fn discard(self) {
        let paths = self.staged.map(|s| s.paths()).unwrap_or_default();
        remove_files(paths.iter().filter_map(|p| local(p)).collect()).await;
    }
}

/// The live data files, as the manifests describe them.
async fn live_files(table: &skade::Table) -> Result<Vec<LiveFile>> {
    let table = table.inner();
    let metadata = table.metadata();
    let Some(snapshot) = metadata.current_snapshot() else {
        return Ok(Vec::new());
    };
    let ts = metadata.current_schema().field_id_by_name("event_ts");
    let manifests = table.manifest_list_reader(snapshot).load().await;
    let mut files = Vec::new();
    for manifest in manifests.map_err(Error::store)?.entries() {
        if manifest.content != ManifestContentType::Data
            || !(manifest.has_added_files() || manifest.has_existing_files())
        {
            continue;
        }
        let entries = table.manifest_reader().read(manifest).await;
        for entry in entries.map_err(Error::store)?.entries() {
            if !entry.is_alive() {
                continue;
            }
            let file = entry.data_file();
            let bound = |bounds: &HashMap<i32, Datum>, unknown| match ts
                .and_then(|id| bounds.get(&id))
                .map(Datum::literal)
            {
                Some(PrimitiveLiteral::Long(us)) => *us,
                _ => unknown,
            };
            files.push(LiveFile {
                path: file.file_path().to_string(),
                bytes: file.file_size_in_bytes(),
                rows: file.record_count(),
                sequence: entry.sequence_number().unwrap_or(0),
                range: (
                    bound(file.lower_bounds(), i64::MIN),
                    bound(file.upper_bounds(), i64::MAX),
                ),
                full: file.file_size_in_bytes() >= FULL_BYTES
                    || file.sort_order_id() == Some(FULL_MARK),
            });
        }
    }
    files.sort_by_key(|f| f.sequence);
    Ok(files)
}

/// How many small files a pass would find: how far along the table already is
/// when it is opened.
pub(super) async fn small_files(table: &skade::Table) -> Result<usize> {
    let files = live_files(table).await?;
    Ok(files.iter().filter(|f| !f.full).count())
}

/// How to read each live file. Made before the first commit of a pass, because
/// the metadata it comes from may be tidied away before the last one.
async fn scan_tasks(table: &skade::Table) -> Result<HashMap<String, FileScanTask>> {
    let scan = table.inner().scan().select_all().build();
    let tasks = scan.map_err(Error::store)?.plan_files().await;
    tasks
        .map_err(Error::store)?
        .map_ok(|t| (t.data_file_path().to_string(), t))
        .try_collect()
        .await
        .map_err(Error::store)
}

/// The rows of some files, one file after the other, in the table's schema.
fn read_files(
    table: &skade::Table,
    tasks: Vec<FileScanTask>,
) -> Result<skade::iceberg::scan::ArrowRecordBatchStream> {
    let options = ArrowReaderOptions::builder()
        .with_data_file_concurrency_limit(1)
        .build();
    let tasks = futures::stream::iter(tasks.into_iter().map(Ok)).boxed();
    ArrowReaderBuilder::new(
        table.inner().file_io().clone(),
        skade::iceberg::Runtime::current(),
    )
    .with_options(options)
    .build()
    .read(tasks)
    .map(|scan| scan.stream())
    .map_err(Error::store)
}

/// Is it time for [`tidy_metadata`]?
pub(super) fn untidy(events: &skade::Table) -> bool {
    events.inner().metadata().snapshots().len() >= KEEP_SNAPSHOTS + TIDY_EVERY
}

/// Delete the metadata of commits nobody looks back at.
///
/// A commit writes a new copy of the table's metadata, which lists every snapshot,
/// and a new list of every manifest. Both grow with each commit, and nothing
/// removes the earlier copies, so what they take grows with the square of the
/// number of commits: in time more than the events themselves.
///
/// Files younger than `grace` stay, for the queries that may be reading them.
pub(super) async fn tidy_metadata(events: &mut skade::Table, grace: Duration) -> Result<usize> {
    events
        .expire_snapshots_keep(KEEP_SNAPSHOTS)
        .await
        .map_err(Error::store)?;
    let table = events.inner();
    let mut used: HashSet<PathBuf> = HashSet::new();
    for snapshot in table.metadata().snapshots() {
        used.extend(local(snapshot.manifest_list()));
        let manifests = table.manifest_list_reader(snapshot).load().await;
        let manifests = manifests.map_err(Error::store)?;
        used.extend(
            manifests
                .entries()
                .iter()
                .filter_map(|m| local(&m.manifest_path)),
        );
    }
    let current = table.metadata_location().and_then(local);
    let (Some(current), false) = (current, used.is_empty()) else {
        return Ok(0);
    };
    tokio::task::spawn_blocking(move || sweep_metadata(&current, &used, grace))
        .await
        .map_err(Error::store)?
        .map_err(Error::store)
}

fn sweep_metadata(
    current: &Path,
    used: &HashSet<PathBuf>,
    grace: Duration,
) -> std::io::Result<usize> {
    let Some(dir) = current.parent() else {
        return Ok(0);
    };
    let mut tables = Vec::new();
    let mut unused = Vec::new();
    for entry in std::fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Ok(written) = entry.metadata().and_then(|m| m.modified()) else {
            continue;
        };
        if name.ends_with(".metadata.json") {
            tables.push((written, path));
        } else if name.ends_with(".avro") && !used.contains(&path) {
            unused.push((written, path));
        }
    }
    // The newest few stay whatever their age: they are what a torn commit is
    // rolled back to.
    tables.sort();
    tables.truncate(tables.len().saturating_sub(KEEP_SNAPSHOTS));
    let mut removed = 0;
    for (written, path) in tables.into_iter().chain(unused) {
        let age = SystemTime::now().duration_since(written);
        if path != current && age.is_ok_and(|age| age >= grace) {
            removed += usize::from(std::fs::remove_file(&path).is_ok());
        }
    }
    Ok(removed)
}

/// Every file the table consists of at this moment: its metadata, the manifests and
/// the live data.
pub(super) async fn current_files(events: &skade::Table) -> Result<HashSet<PathBuf>> {
    let table = events.inner();
    let outside = || Error::store("the events table is not in local storage");
    let mut files = HashSet::new();
    let mut add = |location: &str| {
        files.insert(local(location).ok_or_else(outside)?);
        Ok::<_, Error>(())
    };
    add(table.metadata_location().ok_or_else(outside)?)?;
    if let Some(snapshot) = table.metadata().current_snapshot() {
        add(snapshot.manifest_list())?;
        let manifests = table.manifest_list_reader(snapshot).load().await;
        for manifest in manifests.map_err(Error::store)?.entries() {
            add(&manifest.manifest_path)?;
        }
    }
    for file in events.live_data_files().await.map_err(Error::store)? {
        add(&file)?;
    }
    Ok(files)
}

/// Where the table's data files are.
pub(super) fn data_dir(events: &skade::Table) -> Option<PathBuf> {
    Some(local(events.inner().metadata().location())?.join("data"))
}

/// Delete data files that no snapshot needs: what a pass had written, or replaced,
/// when the process ended. Only for the start, before anything reads or writes, and only
/// for a table that [`super::place::check`] passes.
pub(super) async fn sweep_data(events: &skade::Table) -> Result<usize> {
    let live = events.live_data_files().await.map_err(Error::store)?;
    let live: Option<HashSet<PathBuf>> = live.iter().map(|p| local(p)).collect();
    let dir = data_dir(events);
    let (Some(live), Some(dir)) = (live, dir) else {
        return Ok(0); // not a local table
    };
    let swept = tokio::task::spawn_blocking(move || -> std::io::Result<usize> {
        let mut found: HashSet<PathBuf> = HashSet::new();
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "parquet") {
                found.insert(path);
            }
        }
        // If the table's files are not the ones found here, the two do not mean
        // the same place, and then nothing here may be called unused.
        if !live.is_subset(&found) {
            tracing::warn!(
                dir = %dir.display(),
                missing = live.difference(&found).count(),
                "data files of the events table are not where they should be; sweeping nothing"
            );
            return Ok(0);
        }
        let unused = found.difference(&live);
        Ok(unused.filter(|p| std::fs::remove_file(p).is_ok()).count())
    });
    swept.await.map_err(Error::store)?.map_err(Error::store)
}

/// The path of a file in local storage.
pub(super) fn local(location: &str) -> Option<PathBuf> {
    let path = location.strip_prefix("file://").unwrap_or(location);
    path.starts_with('/').then(|| PathBuf::from(path))
}

async fn remove_files(paths: Vec<PathBuf>) {
    let removed = tokio::task::spawn_blocking(move || {
        for path in paths {
            if let Err(e) = std::fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(file = %path.display(), error = %e, "could not delete a replaced data file");
                }
            }
        }
    });
    let _ = removed.await;
}

#[cfg(test)]
mod tests {
    use garmr_core::{ColdArchive, Event};

    use super::*;
    use crate::schema::{build_events_batch, events_schema};
    use crate::state::StateStore;

    /// An events table with its own writer, and a merger on it.
    struct Fixture {
        dir: PathBuf,
        wh: Arc<skade::Warehouse>,
        state: StateStore,
        merger: Merger,
    }

    impl Fixture {
        async fn new(tag: &str) -> Self {
            let id = format!("garmr-merge-{tag}-{}", std::process::id());
            let dir = std::env::temp_dir().join(id);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let wh = Arc::new(skade::open(&dir.join("warehouse")).await.unwrap());
            let mut events = wh
                .table_or_create(T_EVENTS, &events_schema())
                .await
                .unwrap();
            let state = StateStore::open(&dir.join("state.redb")).unwrap();
            let compact = CompactCfg {
                threshold: 8,
                gc_grace: Duration::ZERO,
                prune_sealed: true,
                state: state.clone(),
                search: None,
                classes: Vec::new(),
            };
            let (tx, mut swaps) = mpsc::channel::<Swap>(1);
            tokio::spawn(async move {
                while let Some(swap) = swaps.recv().await {
                    swap.commit(&mut events, Duration::ZERO).await;
                }
            });
            let merger = Merger::new(wh.clone(), compact, tx);
            Self {
                dir,
                wh,
                state,
                merger,
            }
        }

        async fn table(&self) -> skade::Table {
            self.wh.table(T_EVENTS).await.unwrap()
        }

        /// One commit with one event per day given, counted from the epoch.
        async fn append(&self, days: &[i64]) {
            let event = |day: &i64| Event {
                ts: chrono::DateTime::from_timestamp(day * 86_400 + 3_600, 0).unwrap(),
                host: "h".into(),
                service: "s".into(),
                source: "journald".into(),
                environment: "test".into(),
                severity: "info".into(),
                log_type: "system".into(),
                message: format!("day {day}"),
                fields: Default::default(),
            };
            let events: Vec<Event> = days.iter().map(event).collect();
            let batch = build_events_batch(&events).unwrap();
            self.table().await.append(&[batch]).await.unwrap();
        }

        fn seal(&self, id: &str, from_day: i64, to_day: i64) {
            let day = 86_400_000_000;
            let archive = ColdArchive {
                id: id.into(),
                kind: "plain".into(),
                file: format!("{id}.parquet"),
                start_us: from_day * day,
                end_us: to_day * day,
                rows: 1,
                bytes_in: 0,
                bytes_out: 0,
                checksum: String::new(),
                hot_pruned: false,
                sealed_at: chrono::Utc::now(),
                legal_hold: false,
                excluded_sources: Some(Vec::new()),
            };
            self.state.put_cold_archive(&archive).unwrap();
        }

        /// The live files with the number of rows in each.
        async fn files(&self) -> Vec<(String, u64)> {
            let files = live_files(&self.table().await).await.unwrap();
            files.into_iter().map(|f| (f.path, f.rows)).collect()
        }

        async fn rows(&self) -> u64 {
            self.table().await.count().await.unwrap()
        }

        fn parquet_files(&self) -> usize {
            fn count(dir: &Path, n: &mut usize) {
                for entry in std::fs::read_dir(dir).unwrap().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        count(&path, n);
                    } else {
                        *n += usize::from(path.extension().is_some_and(|e| e == "parquet"));
                    }
                }
            }
            let mut n = 0;
            count(&self.dir.join("warehouse"), &mut n);
            n
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn small_files_become_one_with_every_row_in_it() {
        let mut f = Fixture::new("small").await;
        for day in 1..=12 {
            f.append(&[day, day]).await;
        }
        assert_eq!(f.files().await.len(), 12);
        assert!(f.merger.run().await);
        let files = f.files().await;
        assert_eq!(files.len(), 1);
        assert_eq!((files[0].1, f.rows().await), (24, 24));

        let ranges = live_files(&f.table().await).await.unwrap()[0].range;
        let hour = 3_600_000_000;
        let day = |d: i64| d * 86_400_000_000 + hour;
        assert_eq!(ranges, (day(1), day(12)), "the bounds the next pass reads");

        // The replaced files go once the grace is over.
        for _ in 0..100 {
            if f.parquet_files() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(f.parquet_files(), 1);
        assert_eq!(f.rows().await, 24);
    }

    #[tokio::test]
    async fn a_file_is_rewritten_only_when_it_loses_rows() {
        let mut f = Fixture::new("prune").await;
        f.append(&[1, 2, 10, 11]).await;
        let first = f.files().await;

        assert!(f.merger.run().await);
        assert_eq!(f.files().await, first, "nothing to merge, nothing to drop");

        f.seal("week", 0, 7);
        assert!(f.merger.run().await);
        let second = f.files().await;
        assert_eq!(second.len(), 1);
        assert_ne!(second[0].0, first[0].0);
        assert_eq!(second[0].1, 2, "the archived days are gone");
        assert!(f.state.list_cold_archives().unwrap()[0].hot_pruned);

        // Sealed, but this file has nothing of it.
        f.seal("later", 20, 27);
        assert!(f.merger.run().await);
        assert_eq!(f.files().await, second);

        // All of it: the file goes, and nothing comes instead.
        f.seal("second-week", 7, 14);
        assert!(f.merger.run().await);
        assert!(f.files().await.is_empty());
        assert_eq!(f.rows().await, 0);
        f.append(&[30]).await;
        assert_eq!(f.rows().await, 1);
    }

    /// What is committed while a pass works on the files before it.
    #[tokio::test]
    async fn rows_that_arrive_during_a_pass_stay() {
        let mut f = Fixture::new("beside").await;
        for day in 1..=8 {
            f.append(&[day]).await;
        }
        let (tx, mut swaps) = mpsc::channel::<Swap>(1);
        f.merger.swaps = tx;
        let mut table = f.table().await;
        let mut merger = Merger::new(
            f.merger.wh.clone(),
            f.merger.compact.clone(),
            f.merger.swaps.clone(),
        );
        let pass = tokio::spawn(async move { merger.run().await });
        let swap = swaps.recv().await.unwrap();
        f.append(&[9]).await;
        swap.commit(&mut table, Duration::ZERO).await;
        assert!(pass.await.unwrap());
        assert_eq!(f.rows().await, 9);
        assert_eq!(f.files().await.len(), 2);
    }

    #[tokio::test]
    async fn only_files_nothing_refers_to_are_swept() {
        let f = Fixture::new("sweep").await;
        f.append(&[1]).await;
        let table = f.table().await;
        let live = local(&f.files().await[0].0).unwrap();
        let orphan = live.with_file_name("left-behind.parquet");
        std::fs::copy(&live, &orphan).unwrap();
        assert_eq!(sweep_data(&table).await.unwrap(), 1);
        assert!(!orphan.exists() && live.exists());

        // A live file is missing: then this is not understood, and left alone.
        let moved = live.with_file_name("moved.parquet");
        std::fs::rename(&live, &moved).unwrap();
        assert_eq!(sweep_data(&table).await.unwrap(), 0);
        assert!(moved.exists());
    }

    #[tokio::test]
    async fn metadata_stays_small_however_many_commits_there_are() {
        let f = Fixture::new("tidy").await;
        let mut table = f.table().await;
        let size = |f: &Fixture| {
            let location = table_dir(f).join("metadata");
            std::fs::read_dir(location).unwrap().count()
        };
        fn table_dir(f: &Fixture) -> PathBuf {
            f.dir.join("warehouse/warehouse/main/events")
        }
        for day in 0..100 {
            f.append(&[day]).await;
        }
        table.refresh().await.unwrap();
        assert!(untidy(&table));
        assert!(size(&f) >= 300, "{} files", size(&f));

        // Young files stay: a query may be reading them.
        tidy_metadata(&mut table, Duration::from_secs(600))
            .await
            .unwrap();
        assert!(size(&f) >= 300);
        assert!(!untidy(&table));

        assert!(tidy_metadata(&mut table, Duration::ZERO).await.unwrap() > 150);
        // One manifest per live file, and a few commits to look back at.
        assert!(size(&f) <= 100 + 2 * KEEP_SNAPSHOTS + 2, "{}", size(&f));
        assert_eq!(f.rows().await, 100);

        // And it can be opened again, from the disk.
        let reopened = f.table().await;
        assert_eq!(reopened.count().await.unwrap(), 100);
        assert_eq!(live_files(&reopened).await.unwrap().len(), 100);
    }

    fn file(name: &str, bytes: u64, sequence: i64) -> LiveFile {
        LiveFile {
            path: name.into(),
            bytes,
            rows: 1,
            sequence,
            range: (0, 0),
            full: bytes >= FULL_BYTES,
        }
    }

    fn merged(files: &[LiveFile]) -> Vec<&str> {
        to_merge(files).iter().map(|f| f.path.as_str()).collect()
    }

    const MIB: u64 = 1 << 20;

    #[test]
    fn small_files_are_merged_and_large_ones_wait_until_it_pays() {
        let mut files = vec![
            file("big", 60 * MIB, 1),
            file("full", 200 * MIB, 2),
            file("b", MIB / 2, 4),
            file("a", MIB, 3),
        ];
        assert_eq!(merged(&files), ["a", "b"], "in the order they were written");
        files.extend((0..40).map(|i| file("more", MIB, 5 + i)));
        let names = merged(&files);
        assert_eq!(names[0], "big", "the small ones have become many");
        assert!(!names.contains(&"full"));
    }

    #[test]
    fn one_file_is_nothing_to_merge() {
        assert!(merged(&[]).is_empty());
        assert!(merged(&[file("a", 10, 1)]).is_empty());
        assert!(merged(&[file("a", 10, 1), file("full", FULL_BYTES, 2)]).is_empty());
    }

    /// What a row costs on its way to a full file, as passes go by.
    #[test]
    fn a_row_is_rewritten_a_few_times_and_not_once_per_pass() {
        let mut files: Vec<LiveFile> = Vec::new();
        let (mut written, mut rewritten, mut n) = (0u64, 0u64, 0i64);
        for _ in 0..500 {
            for _ in 0..64 {
                n += 1;
                files.push(file(&n.to_string(), MIB / 16, n));
                written += MIB / 16;
            }
            let merge: Vec<LiveFile> = to_merge(&files).into_iter().cloned().collect();
            let bytes: u64 = merge.iter().map(|f| f.bytes).sum();
            rewritten += bytes;
            files.retain(|f| !merge.contains(f));
            n += 1;
            files.push(file(&n.to_string(), bytes, n));
        }
        assert!(rewritten / written < 8, "{} times", rewritten / written);
        assert!(files.len() < 40, "{} files left", files.len());
    }
}
