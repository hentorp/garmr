// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Querying the cold tier: the Splunk *thaw* half.
//!
//! Given a time range, find the cold archives whose window overlaps it, verify
//! each archive's BLAKE3 checksum against the manifest, thaw the parquet
//! payloads into a scratch directory, register that directory as the `events`
//! table in a throwaway DataFusion session, and run the caller's SQL over it.
//! The scratch directory is removed when the query returns; stale scratch dirs
//! orphaned by a crash are swept on the next query and the next retention pass.
//!
//! An archive in S3 is restored into the scratch directory too, so it is gone when the
//! query is. At most [`MAX_CONCURRENT`] queries run at a time, and each makes sure that
//! the disk has room for what it is about to write before it writes any of it. There is
//! no fixed limit on how much that may be: one would make a busy day unqueryable on a
//! host with terabytes free.
//!
//! Verification + decompression are CPU/IO-bound and run on the blocking pool
//! so a cold query on the daemon never stalls the async runtime. A checksum
//! mismatch is a hard error naming the archive — better a failed hunt than
//! silently querying corrupted history.
//!
//! The SQL is executed as given (the same contract as the hot `events.sql`
//! lane): the caller is responsible for read-only enforcement. The CLI
//! `cold-query` command and the daemon's `/api/cold-query` both apply the AST
//! guard before calling in.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use datafusion::dataframe::DataFrameWriteOptions;
use datafusion::prelude::{ParquetReadOptions, SessionContext};
use garmr_core::{ColdArchiverKind, Config, Error, Result};
use garmr_store::limits::{free_bytes, Lane};
use garmr_store::{ResultCap, Store};
use skade::arrow_array::RecordBatch;
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::archiver::{blake3_file, kind_from_str, make_archiver};

/// An unbounded (no `--from`/`--to`) query refuses to thaw more than this many
/// parquet bytes at once — a full-history query over years of archives would
/// otherwise silently duplicate the whole cold tier onto scratch disk. A
/// bounded query proceeds regardless: the operator named the range.
const UNBOUNDED_THAW_BUDGET: u64 = 4 * 1024 * 1024 * 1024;

/// How many cold queries this process runs at once; more wait. Each reads, hashes and
/// decompresses whole archives.
const MAX_CONCURRENT: usize = 2;
static SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT);

/// What the queries now running were promised of the disk. Without it two that start
/// together would both be promised the same free space.
static RESERVED: AtomicU64 = AtomicU64::new(0);

/// Free space a cold query leaves for the daemon, which stops ingesting without it.
const DISK_RESERVE: u64 = 1024 * 1024 * 1024;

/// Scratch dirs older than this are considered orphaned by a crash and swept.
const STALE_SCRATCH_SECS: u64 = 24 * 3600;

/// What a cold query touched and returned.
#[derive(Debug)]
pub struct ColdQueryResult {
    /// Cold archives overlapping the range (0 = the range hit no archive —
    /// distinct from a query that matched no rows).
    pub archives: usize,
    pub batches: Vec<RecordBatch>,
    /// The result was cut at the caller's [`ResultCap`].
    pub truncated: bool,
}

/// Reads the cold tier.
pub struct ColdQuery {
    store: Store,
    cold_dir: PathBuf,
    /// Optional S3 cold tier (from GARMR_S3_* env). When set, archives whose
    /// local copy was dropped after upload are fetched back on demand.
    s3: Option<crate::s3::S3Cold>,
}

impl ColdQuery {
    pub fn new(store: Store, cfg: &Config) -> Self {
        // S3 cold tier (optional). A build error (e.g. a bad endpoint) degrades
        // to local-only cold rather than failing construction — logged loudly.
        let s3 = match crate::s3::S3Cold::from_env() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "cold-query: S3 backend init failed; reading local cold only");
                None
            }
        };
        Self {
            store,
            cold_dir: cfg.retention.cold_dir.clone(),
            s3,
        }
    }

    /// This reader with an S3 tier in memory.
    #[cfg(test)]
    pub(crate) fn with_s3(mut self, s3: crate::s3::S3Cold) -> Self {
        self.s3 = Some(s3);
        self
    }

    /// Run `sql` over the cold archives overlapping `[from_us, to_us)` (either
    /// bound `None` = unbounded). The archives are exposed as the table
    /// `events`.
    pub async fn query(
        &self,
        sql: &str,
        from_us: Option<i64>,
        to_us: Option<i64>,
    ) -> Result<ColdQueryResult> {
        self.query_scoped(sql, from_us, to_us, None).await
    }

    /// [`query`](Self::query) over only the events from the sources in `allowed`.
    /// `None` is every source.
    pub async fn query_scoped(
        &self,
        sql: &str,
        from_us: Option<i64>,
        to_us: Option<i64>,
        allowed: Option<&[String]>,
    ) -> Result<ColdQueryResult> {
        self.run(sql, from_us, to_us, allowed, None).await
    }

    /// [`query_scoped`](Self::query_scoped) that stops reading at `cap`.
    pub async fn query_capped(
        &self,
        sql: &str,
        from_us: Option<i64>,
        to_us: Option<i64>,
        allowed: Option<&[String]>,
        cap: ResultCap,
    ) -> Result<ColdQueryResult> {
        self.run(sql, from_us, to_us, allowed, Some(cap)).await
    }

    async fn run(
        &self,
        sql: &str,
        from_us: Option<i64>,
        to_us: Option<i64>,
        allowed: Option<&[String]>,
        cap: Option<ResultCap>,
    ) -> Result<ColdQueryResult> {
        let arcs = self.store.state.cold_archives_overlapping(from_us, to_us)?;
        if arcs.is_empty() {
            return Ok(ColdQueryResult {
                archives: 0,
                batches: vec![],
                truncated: false,
            });
        }
        if from_us.is_none() && to_us.is_none() {
            let total: u64 = arcs.iter().map(|a| a.bytes_in).sum();
            if total > UNBOUNDED_THAW_BUDGET {
                return Err(Error::QueryLimit(format!(
                    "unbounded cold query would thaw {} archives (~{} MB) to scratch disk — \
                     narrow it with --from/--to",
                    arcs.len(),
                    total / (1024 * 1024),
                )));
            }
        }

        let permit = SLOTS.acquire().await.map_err(Error::store)?;
        sweep_stale_scratch(&self.cold_dir);
        // Where each archive is now. One that is not here is fetched from S3 first.
        let mut need = 0u64;
        let mut parts = Vec::with_capacity(arcs.len());
        for a in &arcs {
            let kind = kind_from_str(&a.kind)?;
            let local = a.path(&self.cold_dir);
            let fetch = self.s3.is_some() && !local.exists();
            if fetch {
                need += a.bytes_out;
            }
            // A plain archive is the parquet file, and is linked to where it is.
            if kind != ColdArchiverKind::Plain {
                need += a.bytes_in;
            }
            if allowed.is_some() {
                need += a.bytes_in;
            }
            parts.push((kind, local, fetch));
        }
        let scratch = Arc::new(Scratch::new(&self.cold_dir, need, permit)?);
        // The thaw runs on a thread that a timeout does not stop. This tells it to.
        let _cancel = CancelOnDrop(scratch.clone());

        if let Some(s3) = &self.s3 {
            for (i, (a, (_, path, fetch))) in arcs.iter().zip(&mut parts).enumerate() {
                if *fetch {
                    *path = scratch.dir.join(format!("fetched-{i:05}"));
                    s3.download(&a.file, path, a.bytes_out).await?;
                }
            }
        }

        // Verify + thaw on the blocking pool (BLAKE3 over the file + decompress).
        let thawed = scratch.dir.join("thawed");
        std::fs::create_dir(&thawed).map_err(Error::store)?;
        {
            let (arcs, scratch, thawed) = (arcs.clone(), scratch.clone(), thawed.clone());
            tokio::task::spawn_blocking(move || {
                for (i, (a, (kind, path, fetched))) in arcs.iter().zip(parts).enumerate() {
                    if scratch.cancelled.load(Ordering::Relaxed) {
                        return Err(Error::store("cold query cancelled"));
                    }
                    let actual = blake3_file(&path)?;
                    if actual != a.checksum {
                        return Err(Error::store(format!(
                            "cold archive {} failed its integrity check (checksum mismatch) — \
                             refusing to query it",
                            a.path(Path::new("")).display(),
                        )));
                    }
                    let part = thawed.join(format!("part-{i:05}.parquet"));
                    if kind == ColdArchiverKind::Plain {
                        // A link and not the file itself: retention may delete the
                        // archive while the query reads it. Archives never change, so
                        // sharing the bytes is safe.
                        if std::fs::hard_link(&path, &part).is_err() {
                            std::fs::copy(&path, &part).map_err(Error::store)?;
                        }
                    } else {
                        let bytes = make_archiver(kind, 0)?.thaw(&path)?;
                        std::fs::write(&part, &bytes).map_err(Error::store)?;
                    }
                    if fetched {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                Ok::<_, Error>(())
            })
            .await
            .map_err(|e| Error::store(format!("thaw task panicked: {e}")))??;
        }

        let lane = self.store.events.lane();
        let mut ctx = lane.session()?;
        let path = thawed
            .to_str()
            .ok_or_else(|| Error::store("non-UTF-8 cold_dir path"))?;
        ctx.register_parquet("events", path, ParquetReadOptions::default())
            .await
            .map_err(Error::store)?;
        if let Some(allowed) = allowed {
            let copy = scratch.dir.join("allowed.parquet");
            let copy = copy
                .to_str()
                .ok_or_else(|| Error::store("non-UTF-8 cold_dir path"))?;
            ctx = only_sources(&ctx, allowed, copy, lane).await?;
        }
        let (sql, lane2) = (sql.to_string(), lane.clone());
        // The files must outlive the query, which a timeout here does not end at once.
        let files = scratch.clone();
        let work = async move {
            let _files = files;
            let df = ctx.sql(&sql).await.map_err(Error::store)?;
            Ok(match cap {
                Some(cap) => {
                    let got = lane2.collect_capped(df, cap).await?;
                    (got.batches, got.cut.is_some())
                }
                None => (lane2.collect(df).await?, false),
            })
        };
        let (batches, truncated) = lane.run(work).await?;
        Ok(ColdQueryResult {
            archives: arcs.len(),
            batches,
            truncated,
        })
    }
}

/// A session over a copy, written to the file `copy`, of only the rows of `ctx`'s
/// `events` whose source is in `allowed`.
///
/// A filter is not enough here: DataFusion may run the caller's conditions on a row before
/// the source is checked, and a condition that fails on it tells that the row is there.
async fn only_sources(
    ctx: &SessionContext,
    allowed: &[String],
    copy: &str,
    lane: &Lane,
) -> Result<SessionContext> {
    let options = DataFrameWriteOptions::new().with_single_file_output(true);
    let write = async {
        garmr_store::sql_guard::source_session(ctx, allowed)
            .await?
            .table("events")
            .await?
            .write_parquet(copy, options, None)
            .await
    };
    write.await.map_err(|e| lane.error(e))?;
    let ctx = lane.session()?;
    ctx.register_parquet("events", copy, ParquetReadOptions::default())
        .await
        .map_err(Error::store)?;
    Ok(ctx)
}

/// What a running query holds: its directory, its slot and its share of the disk. All
/// three go when the last user does, which after a timeout is the thaw thread.
struct Scratch {
    dir: PathBuf,
    reserved: u64,
    cancelled: AtomicBool,
    _slot: SemaphorePermit<'static>,
}

impl Scratch {
    /// Set `need` bytes aside and make the directory, or say that there is no room.
    fn new(cold_dir: &Path, need: u64, slot: SemaphorePermit<'static>) -> Result<Self> {
        let scratch = Self {
            dir: cold_dir.join(format!(".thaw-{}", uuid::Uuid::new_v4())),
            reserved: need,
            cancelled: AtomicBool::new(false),
            _slot: slot,
        };
        // First claimed, then checked, so that of two that start together one sees the
        // other. Dropping `scratch` gives it back.
        let claimed = RESERVED.fetch_add(need, Ordering::SeqCst) + need;
        let free = free_bytes(cold_dir);
        if let Some(free) = free.filter(|f| need > 0 && f.saturating_sub(DISK_RESERVE) < claimed) {
            const MB: u64 = 1024 * 1024;
            return Err(Error::QueryLimit(format!(
                "the archives in this range need {} MB of temporary disk space and {} MB is free \
                 ({} MB of it is kept for other use): narrow the time range",
                need / MB,
                free / MB,
                (DISK_RESERVE + claimed - need) / MB
            )));
        }
        std::fs::create_dir_all(&scratch.dir).map_err(Error::store)?;
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        RESERVED.fetch_sub(self.reserved, Ordering::SeqCst);
        remove_dir_all_quiet(&self.dir);
    }
}

struct CancelOnDrop(Arc<Scratch>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::Relaxed);
    }
}

fn remove_dir_all_quiet(p: &Path) {
    if let Err(e) = std::fs::remove_dir_all(p) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %p.display(), error = %e, "failed to remove cold thaw scratch dir");
        }
    }
}

/// Best-effort removal of `.thaw-*` dirs left behind by a crashed/killed query.
/// Only sweeps dirs untouched for [`STALE_SCRATCH_SECS`], so a concurrent
/// query's live scratch is never removed.
pub(crate) fn sweep_stale_scratch(cold_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(cold_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(".thaw-") {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() > STALE_SCRATCH_SECS);
        if stale {
            tracing::info!(dir = %entry.path().display(), "sweeping stale cold-query scratch dir");
            remove_dir_all_quiet(&entry.path());
        }
    }
}
