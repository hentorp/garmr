// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The retention pass: roll aged event windows out of the hot lakehouse into
//! the cold tier.
//!
//! One pass finds the **non-empty** `window_days`-sized `[start, end)` windows
//! of `event_ts` older than the cutoff (`now - retention_days`) and past the
//! watermark — one bucket query, so a sparse or very old history doesn't cost
//! one scan per empty window — then seals each into a cold archive and records
//! it in the manifest. The monotonic watermark advances past every sealed
//! window (and finally to the archive horizon), so a window is sealed exactly
//! once and re-running is a no-op — safe to call on a timer.
//!
//! A seal never replaces an archive it could not reproduce. By the time a window
//! is looked at again its rows may have been pruned from hot, so the hot table
//! says nothing about what the archive holds. Two rules follow:
//!
//! - **No window starts before the watermark.** Windows are aligned to multiples
//!   of `window_days`, so after that setting changes the next aligned window can
//!   reach back over days that are already sealed. It is cut off at the
//!   watermark: the first window after a change is shorter, and no two archives
//!   overlap or share an id.
//! - **A recorded archive is finished, not sealed again.** If the process dies
//!   between recording an archive and moving the watermark, the next pass checks
//!   the archive, completes its upload and moves on. It seals that window again
//!   only if no copy is intact and its rows have not been pruned.
//!
//! Rows of an erased subject (`garmr erase`) are left out of the archive, unless
//! the window is under legal hold. A late one can still be hot when its window is
//! sealed, and no later compaction could remove it from there.
//!
//! The CPU-heavy part (parquet encode + compress + checksum) runs on the
//! blocking pool, not the async runtime, so a retention pass never stalls
//! ingest/triage under `serve`. A window is sealed BY STREAMING: an ordered
//! scan is piped batch-by-batch (through a small bounded channel) into a
//! parquet writer that spills straight to a staging file, so even a dense
//! firehose day (millions of rows, multi-GB of Arrow) never materialises in
//! RAM — peak memory is a handful of in-flight batches, independent of window
//! size. (This replaced a whole-window-in-RAM seal that OOM-thrashed a busy
//! `serve` at startup once the hot table held a migrated multi-month backlog.)
//!
//! Hot-store pruning is NOT done here: the seal only delivers the durable,
//! queryable cold copy (the Splunk *frozen→thawed* half), and archived rows
//! remain hot at seal time (`ColdArchive.hot_pruned = false`). Reclaiming hot
//! space happens later, at the store's compaction rebuild, which drops rows
//! whose `event_ts` falls inside a window this manifest records as sealed (see
//! `garmr-store::events::compaction::build_prune_hook` — the rebuild is the one
//! safe moment to shrink the hot table). Each manifest entry also records the
//! sources its seal left out (`ColdArchive.excluded_sources`), and the rebuild
//! keeps their rows: the archive does not have them, whatever the config says by
//! then. Late-arriving events below the watermark
//! are not back-archived — real log streams are near-ordered — and because
//! pruning keys on sealed-window MEMBERSHIP, such rows stay hot forever rather
//! than being destroyed (an epoch-clock device's stream survives). The one
//! documented loss class: a row arriving >retention_days late into a window
//! that was already sealed is pruned without being in that archive — i.e.
//! re-imported history of an archived period should be re-sealed or thawed,
//! not replayed into hot ingest.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use futures::StreamExt;
use garmr_core::{ColdArchive, Config, Error, Result};
use garmr_store::{Erasures, Store};
use skade::arrow_array::{Array, Int64Array, RecordBatch};
use skade::parquet::arrow::ArrowWriter;
use skade::parquet::basic::{Compression, ZstdLevel};
use skade::parquet::file::properties::WriterProperties;

use crate::archiver::{blake3_file, kind_str, make_archiver, ColdArchiver};

const MICROS_PER_DAY: i64 = 86_400_000_000;

/// What a retention pass did.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RetentionRun {
    /// Windows newly sealed this pass.
    pub windows: u64,
    /// Rows sealed this pass.
    pub rows: u64,
    /// Archive bytes written this pass.
    pub bytes_out: u64,
    /// Watermark (`event_ts` micros) after the pass.
    pub watermark_us: Option<i64>,
}

/// Seals aged windows into the cold tier.
pub struct RetentionManager {
    store: Store,
    cold_dir: std::path::PathBuf,
    archiver: Arc<dyn ColdArchiver>,
    window_us: i64,
    retention_days: i64,
    /// zstd level for the parquet payload (clamped to parquet's 1..=22).
    parquet_level: i32,
    /// Sources excluded from sealing (`[[retention.class]]`): their rows never
    /// enter an archive, so class pruning of the hot copy is the end of them.
    /// Written into every manifest entry this manager creates, so the prune side
    /// knows what each archive is missing after the config has moved on.
    excluded_sources: Vec<String>,
    /// Optional S3 cold tier (from GARMR_S3_* env). `None` = local-only cold.
    s3: Option<crate::s3::S3Cold>,
}

impl RetentionManager {
    /// Build from config. Errors if the configured archiver isn't compiled in
    /// or `window_days` overflows the microsecond math.
    pub fn new(store: Store, cfg: &Config) -> Result<Self> {
        let archiver: Arc<dyn ColdArchiver> =
            make_archiver(cfg.retention.archiver, cfg.retention.compression_level)?.into();
        let window_us = (cfg.retention.window_days.max(1) as i64)
            .checked_mul(MICROS_PER_DAY)
            .ok_or_else(|| Error::Config("retention.window_days is absurdly large".into()))?;
        Ok(Self {
            store,
            cold_dir: cfg.retention.cold_dir.clone(),
            excluded_sources: cfg
                .retention
                .class
                .iter()
                .map(|c| c.source.clone())
                .collect(),
            archiver,
            window_us,
            retention_days: cfg.store.retention_days as i64,
            parquet_level: cfg.retention.compression_level.clamp(1, 22),
            s3: crate::s3::S3Cold::from_env()?,
        })
    }

    /// Run one retention pass as of `now`.
    pub async fn run_once(&self, now: DateTime<Utc>) -> Result<RetentionRun> {
        std::fs::create_dir_all(&self.cold_dir).map_err(Error::store)?;

        let cutoff_us = (now - Duration::days(self.retention_days)).timestamp_micros();
        // Only whole windows strictly before this horizon are archived.
        let horizon_us = floor_to(cutoff_us, self.window_us);
        self.finish_recorded_archives(now).await?;
        crate::query::sweep_stale_scratch(&self.cold_dir);
        self.drop_restored_copies().await?;
        let watermark = self.store.state.cold_watermark_us()?;

        let mut run = RetentionRun {
            watermark_us: watermark,
            ..Default::default()
        };
        if watermark.is_some_and(|w| w >= horizon_us) {
            return Ok(run); // nothing has aged past the horizon since last pass
        }

        for bucket in self.nonempty_buckets(watermark, horizon_us).await? {
            let (Some(w), Some(end)) = (
                bucket.checked_mul(self.window_us),
                (bucket + 1).checked_mul(self.window_us),
            ) else {
                tracing::warn!(bucket, "skipping window with out-of-range timestamp");
                continue;
            };
            // Everything before the watermark is sealed already. Only the first
            // window can reach back past it, and only after `window_days`
            // changed.
            let start = watermark.map_or(w, |sealed_to| w.max(sealed_to));
            if start > w {
                tracing::info!(
                    window = %window_id(start),
                    aligned_start = %window_id(w),
                    "window_days changed: shortening this window so it starts where sealing left off"
                );
            }
            let (rows, bytes_out) = self.seal_window(start, end, now).await?;
            if rows > 0 {
                run.windows += 1;
                run.rows += rows;
                run.bytes_out += bytes_out;
            }
            self.store.state.set_cold_watermark_us(end)?;
            run.watermark_us = Some(end);
        }
        // Advance to the horizon even when the tail windows were empty, so the
        // next pass starts from here instead of rescanning.
        self.store.state.set_cold_watermark_us(horizon_us)?;
        run.watermark_us = run
            .watermark_us
            .map(|w| w.max(horizon_us))
            .or(Some(horizon_us));
        Ok(run)
    }

    /// The distinct non-empty window buckets (`event_ts_micros / window_us`) in
    /// `[watermark, horizon)`, ascending — ONE query regardless of how many
    /// empty windows the span contains (an epoch-0 stray or a long-idle store
    /// costs nothing extra). Assumes post-epoch timestamps (integer division
    /// truncates toward zero, which equals floor for non-negatives).
    async fn nonempty_buckets(&self, watermark: Option<i64>, horizon_us: i64) -> Result<Vec<i64>> {
        let lower = watermark
            .map(|w| format!("event_ts >= {} AND ", ts_literal(w)))
            .unwrap_or_default();
        let sql = format!(
            "SELECT DISTINCT CAST(event_ts AS BIGINT) / {w} AS bucket FROM events \
             WHERE {lower}event_ts < {hi} ORDER BY bucket",
            w = self.window_us,
            hi = ts_literal(horizon_us),
        );
        let batches = self.store.events.sql(&sql).await?;
        let mut buckets = Vec::new();
        for b in &batches {
            let col = b
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| Error::store("bucket query returned a non-int64 column"))?;
            for i in 0..col.len() {
                if !col.is_null(i) {
                    buckets.push(col.value(i));
                }
            }
        }
        Ok(buckets)
    }

    /// Move the watermark past archives that are in the manifest but not yet
    /// behind it: a pass stopped (crash, failed upload) after recording them.
    ///
    /// Their rows count as sealed from the moment they are recorded, so a
    /// compaction may have pruned them since. Sealing the window again would
    /// then replace the archive with whatever is still hot — late rows, or a
    /// source whose class has been removed.
    async fn finish_recorded_archives(&self, now: DateTime<Utc>) -> Result<()> {
        let watermark = self.store.state.cold_watermark_us()?;
        for arc in self.store.state.list_cold_archives()? {
            if watermark.is_some_and(|w| arc.end_us <= w) {
                continue;
            }
            if self.finish_upload(&arc).await? {
                tracing::info!(window = %arc.id, "resumed after an already recorded cold archive");
            } else if !arc.hot_pruned
                && self.seal_window(arc.start_us, arc.end_us, now).await?.0 > 0
            {
                tracing::warn!(window = %arc.id, "cold archive had no intact copy; sealed it again");
            } else {
                tracing::error!(
                    window = %arc.id,
                    file = %arc.file,
                    "cold archive has no intact copy and its rows are no longer hot; leaving it as it is"
                );
            }
            self.store.state.set_cold_watermark_us(arc.end_us)?;
        }
        Ok(())
    }

    /// Remove local copies of archives that are in S3. Cold queries used to restore an
    /// archive next to the sealed ones and leave it there, so a few wide queries undid
    /// what the S3 tier is for. Now they clean up after themselves; this is for what
    /// they left before.
    ///
    /// Only after reading the object back and finding it intact, since the local copy
    /// may be the last good one. An archive that is not in S3 is left alone: it is from
    /// before S3 was configured, and sending it there is not a cleanup.
    async fn drop_restored_copies(&self) -> Result<()> {
        let Some(s3) = &self.s3 else {
            return Ok(());
        };
        for arc in self.store.state.list_cold_archives()? {
            let local = arc.path(&self.cold_dir);
            if !local.exists() {
                continue;
            }
            // S3 being down must not stop the sealing that follows, and the next pass
            // tries again.
            let intact = match s3.exists(&arc.file).await {
                Ok(false) => continue,
                Ok(true) => self.object_is_intact(s3, &arc).await,
                Err(e) => Err(e),
            };
            match intact {
                Ok(true) => {
                    let _ = tokio::fs::remove_file(&local).await;
                    tracing::info!(file = %arc.file, "removed the local copy of an archive kept in S3");
                }
                Ok(false) => tracing::error!(
                    file = %arc.file,
                    "the S3 object of this archive is damaged; keeping the local copy"
                ),
                Err(e) => {
                    tracing::warn!(file = %arc.file, error = %e, "could not check an archive in S3")
                }
            }
        }
        Ok(())
    }

    /// Whether the object holds what was sealed. Needs disk for a copy of it.
    async fn object_is_intact(&self, s3: &crate::s3::S3Cold, arc: &ColdArchive) -> Result<bool> {
        let fetched = self.cold_dir.join(format!(".staging-{}.check", arc.id));
        let intact = match s3.download(&arc.file, &fetched, u64::MAX).await {
            Ok(()) => matches_checksum(&fetched, &arc.checksum).await,
            Err(e) => Err(e),
        };
        let _ = tokio::fs::remove_file(&fetched).await;
        intact
    }

    /// Bring a recorded archive to where a finished seal leaves it: in S3 with
    /// no local copy when S3 is configured, otherwise local. Returns `false`,
    /// having changed nothing, if no copy matches the recorded checksum.
    async fn finish_upload(&self, arc: &ColdArchive) -> Result<bool> {
        let local = arc.path(&self.cold_dir);
        if matches_checksum(&local, &arc.checksum).await? {
            self.offload(arc).await?;
            return Ok(true);
        }
        let Some(s3) = &self.s3 else {
            return Ok(false);
        };
        if !s3.exists(&arc.file).await? {
            return Ok(false);
        }
        let intact = self.object_is_intact(s3, arc).await?;
        if intact {
            // A damaged local file would be read in preference to the object.
            let _ = tokio::fs::remove_file(&local).await;
        }
        Ok(intact)
    }

    /// S3 cold tier: upload a sealed archive to object storage, then drop the
    /// local copy to reclaim disk (ColdQuery fetches it back on read). The
    /// manifest row is written first, so a crash between the two leaves a
    /// recoverable state: the local copy is still there, and the next pass
    /// completes the upload. A no-op when S3 is unconfigured.
    async fn offload(&self, arc: &ColdArchive) -> Result<()> {
        let Some(s3) = &self.s3 else {
            return Ok(());
        };
        let local = arc.path(&self.cold_dir);
        s3.upload(&local, &arc.file).await?;
        let _ = tokio::fs::remove_file(&local).await;
        tracing::debug!(key = %arc.file, "cold archive uploaded to S3; local copy dropped");
        Ok(())
    }

    /// Stream one window out of the hot store and seal it into the cold tier
    /// with BOUNDED memory. An ordered scan is piped batch-by-batch (through a
    /// small bounded channel) into a parquet writer on the blocking pool that
    /// spills straight to a staging file — so a dense firehose day (millions of
    /// rows, multi-GB of Arrow) never materialises in RAM. The staged parquet
    /// is then archived (checksum + optional S3 upload) and recorded in the
    /// manifest. Returns `(rows, archive bytes on disk)`; `rows == 0` is an
    /// empty window (nothing sealed).
    async fn seal_window(
        &self,
        start_us: i64,
        end_us: i64,
        now: DateTime<Utc>,
    ) -> Result<(u64, u64)> {
        // No ORDER BY: a sort is a pipeline breaker — DataFusion's SortExec
        // buffers the WHOLE window in RAM before emitting, which would defeat the
        // streaming seal and re-OOM on a multi-GB window (the very bug this
        // fixes). The archive doesn't need sorted rows: ColdQuery applies its own
        // ORDER BY on read. Keep it unordered so execute_stream truly streams.
        // Class-excluded sources are filtered at the SEAL, not merely pruned
        // later: an archive is immutable and outlives every policy change, so a
        // class row sealed by mistake would sit in cold storage for the archive's
        // whole life — the exact opposite of what the class asked for. Values are
        // single-quoted with `'` doubled; they come from configuration, but an
        // unescaped quote would still let a source name reshape the predicate.
        let excl = if self.excluded_sources.is_empty() {
            String::new()
        } else {
            let list: Vec<String> = self
                .excluded_sources
                .iter()
                .map(|s| format!("'{}'", s.replace('\'', "''")))
                .collect();
            format!(" AND source NOT IN ({})", list.join(", "))
        };
        let sql = format!(
            "SELECT event_ts, host, service, source, environment, severity, log_type, message, \
             fields FROM events WHERE event_ts >= {lo} AND event_ts < {hi}{excl}",
            lo = ts_literal(start_us),
            hi = ts_literal(end_us),
        );
        // Unreadable tombstones or holds stop the pass: sealing can wait.
        let erasures = Erasures::load(&self.store.state)?;
        let mut stream = self.store.events.sql_stream(sql).await?;
        let schema = stream.schema();

        let id = window_id(start_us);
        let staging = self.cold_dir.join(format!(".staging-{id}.parquet"));
        let level = self.parquet_level;

        // Blocking parquet writer: owns the ArrowWriter over the staging file
        // and encodes+compresses each batch as it arrives — off the async
        // runtime. A bounded channel caps how many batches are in flight (the
        // memory bound): async `send().await` yields (never blocks the runtime),
        // the writer pulls with `blocking_recv`. The raw window is never fully
        // resident.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<RecordBatch>(4);
        let staging_w = staging.clone();
        let writer = tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
            let props = WriterProperties::builder()
                .set_compression(Compression::ZSTD(
                    ZstdLevel::try_new(level.clamp(1, 22)).map_err(Error::store)?,
                ))
                .build();
            let file = std::fs::File::create(&staging_w).map_err(Error::store)?;
            let mut w = ArrowWriter::try_new(file, schema, Some(props)).map_err(Error::store)?;
            let (mut rows, mut erased) = (0u64, 0u64);
            while let Some(batch) = rx.blocking_recv() {
                let scanned = batch.num_rows() as u64;
                let batch = erasures.retain(batch)?;
                let kept = batch.num_rows() as u64;
                rows += kept;
                erased += scanned - kept;
                w.write(&batch).map_err(Error::store)?;
            }
            w.close().map_err(Error::store)?;
            Ok((rows, erased))
        });

        // Pump the async scan into the blocking writer.
        let mut scan_err = None;
        while let Some(item) = stream.next().await {
            match item {
                Ok(batch) => {
                    if tx.send(batch).await.is_err() {
                        break; // writer task died; its error surfaces below
                    }
                }
                Err(e) => {
                    scan_err = Some(Error::store(e.to_string()));
                    break;
                }
            }
        }
        drop(tx); // close the channel so the writer finishes and closes the file
        let (rows, erased) = writer
            .await
            .map_err(|e| Error::store(format!("seal writer panicked: {e}")))??;

        if let Some(e) = scan_err {
            let _ = std::fs::remove_file(&staging);
            return Err(e);
        }
        if erased > 0 {
            tracing::info!(window = %id, erased, "left rows of erased subjects out of the archive");
        }
        if rows == 0 {
            let _ = std::fs::remove_file(&staging); // empty window: nothing to seal
            return Ok((0, 0));
        }

        // On-disk parquet size (the archiver's input); for a file-is-the-archive
        // backend this equals the final archive size.
        let bytes_in = std::fs::metadata(&staging).map_err(Error::store)?.len();

        // Archive the staged parquet. `seal_file` lets a plain backend rename it
        // into place (no second full copy in RAM); znippy reads the compressed
        // parquet (much smaller than the raw window) and wraps it.
        let file = format!("{id}.{}", self.archiver.extension());
        let out = self.cold_dir.join(&file);
        let archiver = Arc::clone(&self.archiver);
        let staging_a = staging.clone();
        let out_a = out.clone();
        let outcome = tokio::task::spawn_blocking(move || archiver.seal_file(&out_a, &staging_a))
            .await
            .map_err(|e| Error::store(format!("archive task panicked: {e}")))??;
        let _ = std::fs::remove_file(&staging); // no-op if seal_file renamed it away

        // Sealing a damaged archive again must not release it from a hold.
        let legal_hold = self
            .store
            .state
            .list_cold_archives()?
            .iter()
            .any(|a| a.id == id && a.legal_hold);
        let arc = ColdArchive {
            id: id.clone(),
            kind: kind_str(self.archiver.kind()).to_string(),
            file,
            start_us,
            end_us,
            rows,
            bytes_in,
            bytes_out: outcome.bytes_out,
            checksum: outcome.checksum,
            hot_pruned: false,
            sealed_at: now,
            legal_hold,
            excluded_sources: Some(self.excluded_sources.clone()),
        };
        let bytes_out = arc.bytes_out;
        self.store.state.put_cold_archive(&arc)?;
        self.offload(&arc).await?;
        tracing::info!(
            window = %id,
            rows,
            bytes_in,
            bytes_out,
            kind = %arc.kind,
            "sealed cold window (streamed)"
        );
        Ok((rows, bytes_out))
    }
}

/// Does the file at `path` exist with this BLAKE3 checksum? Hashes on the
/// blocking pool.
async fn matches_checksum(path: &std::path::Path, checksum: &str) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let path = path.to_path_buf();
    let have = tokio::task::spawn_blocking(move || blake3_file(&path))
        .await
        .map_err(|e| Error::store(format!("checksum task panicked: {e}")))??;
    Ok(have == checksum)
}

/// Floor `us` down to a multiple of `window_us` (window boundary). Assumes
/// positive timestamps (all real `event_ts` are post-epoch).
fn floor_to(us: i64, window_us: i64) -> i64 {
    (us / window_us) * window_us
}

/// A DataFusion timestamp literal for a micros value, e.g.
/// `TIMESTAMP '2026-04-08T00:00:00.000000'`. Comparing the `Timestamp(us)`
/// column against this coerces cleanly (no fragile int/timestamp cast).
pub fn ts_literal(us: i64) -> String {
    let dt = DateTime::from_timestamp_micros(us).unwrap_or(DateTime::UNIX_EPOCH);
    format!("TIMESTAMP '{}'", dt.format("%Y-%m-%dT%H:%M:%S%.6f"))
}

/// Stable window key: the UTC date of the window start. Unique per window: every
/// start is a whole day, and no window starts before the last one ended.
fn window_id(start_us: i64) -> String {
    DateTime::from_timestamp_micros(start_us)
        .unwrap_or(DateTime::UNIX_EPOCH)
        .format("%Y-%m-%d")
        .to_string()
}

#[cfg(test)]
mod tests {
    use garmr_core::{ColdArchiverKind, RetentionClass};
    use object_store::{memory::InMemory, ObjectStoreExt};

    use super::*;
    use crate::tests::{event_at, force_compaction, hot_rows, reopen, test_config, tmp};
    use crate::ColdQuery;

    /// Days of rows the fixtures write, one row per day from [`day0`].
    const DAYS: i64 = 21;

    /// A day every window size up to 7 starts a window on, so a fixture's
    /// windows fall in the same places whenever the suite runs.
    fn day0() -> DateTime<Utc> {
        let days = (Utc::now().timestamp() / 86_400 - 60) / 420 * 420;
        DateTime::from_timestamp(days * 86_400, 0).unwrap()
    }

    /// The `now` at which everything before `day` (and half of it) is past
    /// `test_config`'s 30-day retention.
    fn aged_to(day: i64) -> DateTime<Utc> {
        day0() + Duration::days(30 + day) + Duration::hours(12)
    }

    fn row(day: i64, source: &str, msg: &str) -> garmr_core::Event {
        let mut e = event_at(
            day0() + Duration::days(day) + Duration::hours(3),
            msg,
            "10.0.0.9",
        );
        e.source = source.into();
        e
    }

    fn cfg_at(base: &std::path::Path, window_days: u32) -> Config {
        std::fs::create_dir_all(base).unwrap();
        let mut cfg = test_config(base, ColdArchiverKind::Plain);
        cfg.store.compact_snapshot_threshold = 8;
        cfg.retention.window_days = window_days;
        cfg
    }

    /// Every message in the cold tier, sorted. Each archive's checksum is
    /// verified on the way, so a swapped file fails here.
    async fn cold_messages(store: &Store, cfg: &Config) -> Vec<String> {
        let res = ColdQuery::new(store.clone(), cfg)
            .query("SELECT message FROM events ORDER BY message", None, None)
            .await
            .unwrap();
        let mut out = Vec::new();
        for b in &res.batches {
            for i in 0..b.num_rows() {
                out.push(
                    datafusion::arrow::util::display::array_value_to_string(b.column(0), i)
                        .unwrap(),
                );
            }
        }
        out
    }

    /// What identifies an archive's contents; `hot_pruned` may still change.
    fn identity(a: &ColdArchive) -> (String, String, String, i64, i64, u64) {
        (
            a.id.clone(),
            a.file.clone(),
            a.checksum.clone(),
            a.start_us,
            a.end_us,
            a.rows,
        )
    }

    /// Seal with one window size, change it, seal on, and check that every row
    /// ended up in exactly one place and no existing archive was touched.
    async fn change_window_days(from: u32, to: u32, prune_between: bool) {
        let case = format!("{from} -> {to}, pruned between: {prune_between}");
        let base = tmp("window-days");
        let mut cfg = cfg_at(&base, from);
        let before;
        {
            let store = Store::open(&cfg).await.unwrap();
            let rows = (0..DAYS).map(|d| row(d, "aged", &format!("day {d:02}")));
            store.events.append(rows.collect()).await.unwrap();
            RetentionManager::new(store.clone(), &cfg)
                .unwrap()
                .run_once(aged_to(9))
                .await
                .unwrap();
            if prune_between {
                force_compaction(&store).await;
                assert!(hot_rows(&store, "aged").await < DAYS, "{case}: no prune");
            }
            before = store.state.list_cold_archives().unwrap();
            assert!(!before.is_empty(), "{case}: nothing sealed");
        }

        cfg.retention.window_days = to;
        let store = reopen(&cfg).await;
        RetentionManager::new(store.clone(), &cfg)
            .unwrap()
            .run_once(aged_to(DAYS))
            .await
            .unwrap();

        let after = store.state.list_cold_archives().unwrap();
        for old in &before {
            let now = after.iter().find(|a| a.id == old.id).expect("still listed");
            assert_eq!(identity(now), identity(old), "{case}: archive replaced");
        }
        for pair in after.windows(2) {
            assert!(
                pair[0].end_us <= pair[1].start_us,
                "{case}: {} and {} overlap",
                pair[0].id,
                pair[1].id
            );
        }
        // Everything below the watermark is in cold exactly once, and once the
        // hot copies are pruned nothing exists twice or not at all.
        let sealed_days = (store.state.cold_watermark_us().unwrap().unwrap()
            - day0().timestamp_micros())
            / MICROS_PER_DAY;
        let expect: Vec<String> = (0..sealed_days.min(DAYS))
            .map(|d| format!("day {d:02}"))
            .collect();
        assert_eq!(cold_messages(&store, &cfg).await, expect, "{case}");
        force_compaction(&store).await;
        assert_eq!(
            hot_rows(&store, "aged").await,
            DAYS - expect.len() as i64,
            "{case}: hot holds exactly what cold does not"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    fn erase_host(store: &Store, host: &str) {
        store
            .state
            .put_tombstone(&garmr_core::Tombstone {
                id: format!("erase-{host}"),
                field: garmr_core::EraseField::Host,
                value: host.into(),
                from_us: None,
                to_us: None,
                placed_at: Utc::now(),
                reason: "test".into(),
            })
            .unwrap();
    }

    fn row_from(host: &str, day: i64) -> garmr_core::Event {
        let mut e = row(day, "aged", &format!("{host} day {day:02}"));
        e.host = host.into();
        e
    }

    #[tokio::test]
    async fn a_late_row_of_an_erased_subject_is_never_sealed() {
        // It arrived after the erasure and is sealed before any compaction has
        // removed it. An archive is never rewritten on its own, so a row sealed
        // here would stay until somebody runs the erasure again.
        let base = tmp("seal-erased");
        let cfg = cfg_at(&base, 1);
        let store = Store::open(&cfg).await.unwrap();
        erase_host(&store, "victim");
        store
            .events
            .append(vec![
                row_from("victim", 0),
                row_from("bystander", 0),
                row_from("victim", 1), // nothing else in this window
            ])
            .await
            .unwrap();
        RetentionManager::new(store.clone(), &cfg)
            .unwrap()
            .run_once(aged_to(2))
            .await
            .unwrap();

        assert_eq!(cold_messages(&store, &cfg).await, ["bystander day 00"]);
        let arcs = store.state.list_cold_archives().unwrap();
        assert_eq!(arcs.len(), 1, "a window with nothing left is not sealed");
        assert_eq!(arcs[0].rows, 1, "the manifest counts what was sealed");

        force_compaction(&store).await;
        assert_eq!(hot_rows(&store, "aged").await, 0, "and it leaves hot");
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn a_hold_placed_after_the_seal_keeps_what_the_seal_left_out() {
        // The archive does not have the row, so pruning it as sealed would
        // delete the only copy from a held window.
        let base = tmp("seal-erased-then-held");
        let cfg = cfg_at(&base, 1);
        let store = Store::open(&cfg).await.unwrap();
        erase_host(&store, "victim");
        store
            .events
            .append(vec![row_from("victim", 0), row_from("bystander", 0)])
            .await
            .unwrap();
        RetentionManager::new(store.clone(), &cfg)
            .unwrap()
            .run_once(aged_to(1))
            .await
            .unwrap();
        let id = store.state.list_cold_archives().unwrap()[0].id.clone();
        store.state.set_cold_legal_hold(&id, true).unwrap();
        force_compaction(&store).await;
        assert_eq!(hot_rows(&store, "aged").await, 1, "only the erased row");

        store.state.set_cold_legal_hold(&id, false).unwrap();
        force_compaction(&store).await;
        assert_eq!(hot_rows(&store, "aged").await, 0, "released, so erased");
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn a_held_archive_that_is_sealed_again_keeps_the_erased_rows() {
        let base = tmp("reseal-held");
        let (cfg, store, arc) = crash_after_recording(&base).await;
        assert!(arc.legal_hold);
        erase_host(&store, "pve"); // the fixture's only host
        std::fs::write(arc.path(&cfg.retention.cold_dir), b"torn").unwrap();
        RetentionManager::new(store.clone(), &cfg)
            .unwrap()
            .run_once(aged_to(1))
            .await
            .unwrap();
        assert_eq!(cold_messages(&store, &cfg).await, ["login"]);
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn a_larger_window_never_replaces_a_pruned_archive() {
        for (from, to) in [(1, 7), (1, 2), (3, 5)] {
            change_window_days(from, to, true).await;
        }
    }

    #[tokio::test]
    async fn a_larger_window_never_seals_rows_twice() {
        for (from, to) in [(1, 7), (1, 2), (3, 5)] {
            change_window_days(from, to, false).await;
        }
    }

    #[tokio::test]
    async fn a_smaller_window_never_overlaps_an_archive() {
        for (from, to) in [(7, 2), (5, 3), (7, 1)] {
            change_window_days(from, to, true).await;
            change_window_days(from, to, false).await;
        }
    }

    #[tokio::test]
    async fn a_larger_window_leaves_the_s3_copy_alone() {
        let base = tmp("window-days-s3");
        let mut cfg = cfg_at(&base, 1);
        let bucket = Arc::new(InMemory::new());
        let s3_mgr = |store: &Store, cfg: &Config| {
            let mut m = RetentionManager::new(store.clone(), cfg).unwrap();
            m.s3 = Some(crate::s3::S3Cold::over(bucket.clone()));
            m
        };
        let object = |file: String| {
            let bucket = bucket.clone();
            async move {
                let got = bucket.get(&file.as_str().into()).await.unwrap();
                got.bytes().await.unwrap()
            }
        };
        let old;
        let old_bytes;
        {
            let store = Store::open(&cfg).await.unwrap();
            store
                .events
                .append(vec![row(0, "aged", "day 00"), row(3, "aged", "day 03")])
                .await
                .unwrap();
            s3_mgr(&store, &cfg).run_once(aged_to(1)).await.unwrap();
            force_compaction(&store).await;
            assert_eq!(hot_rows(&store, "aged").await, 1, "day 0 left hot");
            old = store.state.list_cold_archives().unwrap().remove(0);
            assert!(!old.path(&cfg.retention.cold_dir).exists(), "S3 only");
            old_bytes = object(old.file.clone()).await;
        }

        cfg.retention.window_days = 7;
        let store = reopen(&cfg).await;
        let mgr = s3_mgr(&store, &cfg);
        mgr.run_once(aged_to(8)).await.unwrap();

        // Not `assert_eq!`: a failure would print two whole archives.
        assert!(
            object(old.file.clone()).await == old_bytes,
            "object replaced"
        );
        let arcs = store.state.list_cold_archives().unwrap();
        assert_eq!(arcs.len(), 2);
        for a in &arcs {
            let local = a.path(&cfg.retention.cold_dir);
            mgr.s3
                .as_ref()
                .unwrap()
                .download(&a.file, &local, u64::MAX)
                .await
                .unwrap();
        }
        assert_eq!(cold_messages(&store, &cfg).await, ["day 00", "day 03"]);
        std::fs::remove_dir_all(&base).ok();
    }

    /// What cold queries used to leave behind, next to the two cases where the local copy
    /// is all there is.
    #[tokio::test]
    async fn a_pass_removes_restored_copies_but_never_the_only_good_one() {
        let base = tmp("restored");
        let cfg = cfg_at(&base, 1);
        let store = Store::open(&cfg).await.unwrap();
        let days = [0, 1, 2].map(|d| row(d, "aged", "x"));
        store.events.append(days.to_vec()).await.unwrap();
        // Sealed before S3 was configured: three local archives.
        let mut mgr = RetentionManager::new(store.clone(), &cfg).unwrap();
        mgr.run_once(aged_to(3)).await.unwrap();
        let bucket = Arc::new(InMemory::new());
        mgr.s3 = Some(crate::s3::S3Cold::over(bucket.clone()));
        let arcs = store.state.list_cold_archives().unwrap();
        let [restored, damaged, never_uploaded] = arcs.as_slice() else {
            panic!("three archives, got {}", arcs.len());
        };
        let local = |a: &ColdArchive| a.path(&cfg.retention.cold_dir);
        let s3 = mgr.s3.as_ref().unwrap();
        s3.upload(&local(restored), &restored.file).await.unwrap();
        bucket
            .put(&damaged.file.as_str().into(), "not it".into())
            .await
            .unwrap();

        mgr.run_once(aged_to(3)).await.unwrap();
        assert!(!local(restored).exists(), "S3 has it");
        assert!(local(damaged).exists(), "S3 has something else");
        assert!(local(never_uploaded).exists(), "S3 does not have it");
        std::fs::remove_dir_all(&base).ok();
    }

    /// Seal day 0 the way a pass does, then stop before the watermark moves:
    /// the state a crash at that point leaves behind. `auth` is sealed, `kunai`
    /// is left out by its class.
    async fn crash_after_recording(base: &std::path::Path) -> (Config, Store, ColdArchive) {
        let mut cfg = cfg_at(base, 1);
        cfg.retention.class = vec![RetentionClass {
            source: "kunai".into(),
            hot_days: 20_000, // nothing in the fixture expires by class
        }];
        let store = Store::open(&cfg).await.unwrap();
        store
            .events
            .append(vec![row(0, "auth", "login"), row(0, "kunai", "exec")])
            .await
            .unwrap();
        std::fs::create_dir_all(&cfg.retention.cold_dir).unwrap();
        let start = day0().timestamp_micros();
        let (rows, _) = RetentionManager::new(store.clone(), &cfg)
            .unwrap()
            .seal_window(start, start + MICROS_PER_DAY, aged_to(1))
            .await
            .unwrap();
        assert_eq!(rows, 1);
        assert_eq!(store.state.cold_watermark_us().unwrap(), None);
        let id = store.state.list_cold_archives().unwrap()[0].id.clone();
        store.state.set_cold_legal_hold(&id, true).unwrap();
        let arc = store.state.list_cold_archives().unwrap().remove(0);
        (cfg, store, arc)
    }

    #[tokio::test]
    async fn a_recorded_archive_is_kept_when_a_pass_resumes() {
        // The rows were pruned between the crash and the next pass, and the
        // class is gone by then. What is still hot in that window is not what
        // the archive holds, so sealing it again would replace the only copy.
        let base = tmp("resume");
        let (mut cfg, store, arc) = crash_after_recording(&base).await;
        force_compaction(&store).await;
        assert_eq!(hot_rows(&store, "auth").await, 0, "pruned: it is archived");

        cfg.retention.class.clear();
        let bucket = Arc::new(InMemory::new());
        let mut mgr = RetentionManager::new(store.clone(), &cfg).unwrap();
        mgr.run_once(aged_to(1)).await.unwrap();

        let after = store.state.list_cold_archives().unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(identity(&after[0]), identity(&arc), "archive replaced");
        assert!(after[0].legal_hold, "the hold survives");
        assert_eq!(cold_messages(&store, &cfg).await, ["login"]);
        assert_eq!(hot_rows(&store, "kunai").await, 1, "left out, so kept hot");
        assert!(store.state.cold_watermark_us().unwrap() >= Some(arc.end_us));

        // With the watermark past it, a later pass leaves it alone as well.
        mgr.s3 = Some(crate::s3::S3Cold::over(bucket.clone()));
        mgr.run_once(aged_to(2)).await.unwrap();
        assert!(arc.path(&cfg.retention.cold_dir).exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn an_interrupted_upload_is_completed_when_a_pass_resumes() {
        let base = tmp("resume-s3");
        let (cfg, store, arc) = crash_after_recording(&base).await;
        force_compaction(&store).await;
        let local = arc.path(&cfg.retention.cold_dir);
        let bytes = std::fs::read(&local).unwrap();

        let bucket = Arc::new(InMemory::new());
        let mut mgr = RetentionManager::new(store.clone(), &cfg).unwrap();
        mgr.s3 = Some(crate::s3::S3Cold::over(bucket.clone()));
        mgr.run_once(aged_to(1)).await.unwrap();

        let got = bucket.get(&arc.file.as_str().into()).await.unwrap();
        assert!(
            got.bytes().await.unwrap() == bytes,
            "the archive is uploaded"
        );
        assert!(!local.exists(), "and the local copy dropped");
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn an_archive_already_in_s3_is_kept_when_a_pass_resumes() {
        // Uploaded, local copy dropped, then the crash. No local file is the
        // normal state here, not a sign that the archive is missing.
        let base = tmp("resume-uploaded");
        let (mut cfg, store, arc) = crash_after_recording(&base).await;
        force_compaction(&store).await;
        let local = arc.path(&cfg.retention.cold_dir);
        let bytes = std::fs::read(&local).unwrap();
        let bucket = Arc::new(InMemory::new());
        let key = arc.file.as_str().into();
        bucket.put(&key, bytes.clone().into()).await.unwrap();
        std::fs::remove_file(&local).unwrap();

        cfg.retention.class.clear();
        let mut mgr = RetentionManager::new(store.clone(), &cfg).unwrap();
        mgr.s3 = Some(crate::s3::S3Cold::over(bucket.clone()));
        mgr.run_once(aged_to(1)).await.unwrap();

        let after = store.state.list_cold_archives().unwrap().remove(0);
        assert_eq!(identity(&after), identity(&arc), "archive replaced");
        let got = bucket.get(&key).await.unwrap().bytes().await.unwrap();
        assert!(got == bytes, "object replaced");
        assert_eq!(
            std::fs::read_dir(&cfg.retention.cold_dir).unwrap().count(),
            0,
            "nothing left behind locally"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn a_damaged_archive_is_resealed_only_while_its_rows_are_hot() {
        for pruned in [false, true] {
            let base = tmp("resume-damaged");
            let (cfg, store, arc) = crash_after_recording(&base).await;
            if pruned {
                force_compaction(&store).await;
                store
                    .events
                    .append(vec![row(0, "auth", "late")])
                    .await
                    .unwrap();
            }
            let local = arc.path(&cfg.retention.cold_dir);
            std::fs::write(&local, b"torn").unwrap();
            RetentionManager::new(store.clone(), &cfg)
                .unwrap()
                .run_once(aged_to(1))
                .await
                .unwrap();

            let after = store.state.list_cold_archives().unwrap().remove(0);
            assert!(after.legal_hold, "the hold survives");
            if pruned {
                // Sealing now would record one late row as the whole window.
                assert_eq!(identity(&after), identity(&arc));
                assert_eq!(std::fs::read(&local).unwrap(), b"torn");
            } else {
                assert_eq!(cold_messages(&store, &cfg).await, ["login"]);
            }
            std::fs::remove_dir_all(&base).ok();
        }
    }
}
