// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What one SQL query may cost.
//!
//! DataFusion has no limits of its own: a sort or a join takes the memory it needs,
//! and `collect` holds the whole result before anyone looks at how large it is. With
//! SQL open to every viewer, `SELECT * FROM events` was enough to have the kernel kill
//! the daemon, ingest and all. So every query runs in a [`Lane`]: a memory pool that
//! spills to disk when it is full and refuses when that is full too, a permit, threads
//! of its own, and a ceiling on the result.
//!
//! The threads are for queries that do not let go. Cancelling a query takes effect when
//! it next gives its thread back, and a join of two large tables may not do that for
//! many minutes. On the daemon's own threads a few of those, each long since answered
//! with a timeout, would leave none for ingest or for `/health`.
//!
//! There are two lanes with nothing in common, one for what people and the agent ask
//! and one for detection. A rule that waits for the same permit as the console does
//! not run while someone keeps the console busy, and an attacker with a viewer's
//! password can do that on purpose.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once, OnceLock};

use datafusion::error::DataFusionError;
use datafusion::execution::disk_manager::{DiskManagerBuilder, DiskManagerMode};
use datafusion::execution::memory_pool::{FairSpillPool, MemoryPool};
use datafusion::execution::runtime_env::{RuntimeEnv, RuntimeEnvBuilder};
use datafusion::logical_expr::LogicalPlan;
use datafusion::prelude::{DataFrame, SessionConfig, SessionContext};
use futures::StreamExt;
use garmr_core::{Config, Error, Result};
use skade::arrow_array::{Array, RecordBatch};
use tokio::sync::{Semaphore, SemaphorePermit};

const MB: u64 = 1024 * 1024;

/// The least memory one partition of a query can work with. Every sort sets 10 MB aside
/// for merging and must hold at least one batch twice; with many cores and little memory
/// it would otherwise fail before it had anything to spill.
const PARTITION_MEMORY: u64 = 64 * MB;

/// How much of a result to keep. The rest is not read.
#[derive(Debug, Clone, Copy)]
pub struct ResultCap {
    pub rows: usize,
    pub bytes: usize,
}

/// Which limit of a [`ResultCap`] cut a result short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Rows,
    Bytes,
}

/// A result that holds at most what was asked for.
#[derive(Debug, Default)]
pub struct Capped {
    pub batches: Vec<RecordBatch>,
    /// Set when there was more.
    pub cut: Option<Cut>,
}

/// A lane's threads, started at its first query. For the life of the process, and not of
/// the store: a tokio runtime cannot be dropped from async code.
type Threads = OnceLock<tokio::runtime::Runtime>;
static QUERY_THREADS: Threads = OnceLock::new();
static DETECTION_THREADS: Threads = OnceLock::new();

/// The resources one class of queries shares.
pub struct Lane {
    name: &'static str,
    threads: &'static Threads,
    permits: Semaphore,
    pool: Arc<dyn MemoryPool>,
    memory: u64,
    partitions: usize,
    spill_dir: PathBuf,
    spill_max: u64,
}

/// Run `work` on another runtime. Dropping the returned future cancels it, and does not
/// wait for that to take effect.
pub(crate) async fn run_on<T, F>(threads: &tokio::runtime::Handle, work: F) -> Result<T>
where
    T: Send + 'static,
    F: Future<Output = Result<T>> + Send + 'static,
{
    // A set, because unlike a bare handle it cancels its tasks when it is dropped.
    let mut task = tokio::task::JoinSet::new();
    task.spawn_on(work, threads);
    match task.join_next().await {
        Some(Ok(done)) => done,
        Some(Err(e)) => Err(Error::store(format!("query task: {e}"))),
        None => Err(Error::store("query task did not start")),
    }
}

impl Lane {
    /// The lanes for people and for detection, in that order.
    pub(crate) fn pair(cfg: &Config) -> (Arc<Self>, Arc<Self>) {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let memory = match cfg.query.memory_mb {
            // An eighth each. Both pools and both results full is then half of what
            // there is; the other half is for ingest, the index and the page cache.
            0 => (visible_memory().unwrap_or(4096 * MB) / 8).clamp(256 * MB, 8192 * MB),
            mb => mb * MB,
        };
        let spill_dir = spill_dir(cfg);
        let lane = |name, threads, partitions| {
            Arc::new(Self {
                name,
                threads,
                // A query may use the lane's whole CPU share, so they go one at a time.
                // Others queue instead of multiplying DataFusion's parallel work.
                permits: Semaphore::new(1),
                pool: Arc::new(FairSpillPool::new(memory as usize)),
                memory,
                partitions: partitions_within(partitions, memory),
                spill_dir: spill_dir.clone(),
                spill_max: cfg.query.spill_max_mb * MB,
            })
        };
        (
            lane("garmr-query", &QUERY_THREADS, query_partitions(cores)),
            lane(
                "garmr-detect",
                &DETECTION_THREADS,
                query_partitions(cores.div_ceil(2)),
            ),
        )
    }

    /// Run `work` on the lane's threads. Dropping the returned future cancels it, and
    /// does not wait for that to take effect.
    pub async fn run<T, F>(&self, work: F) -> Result<T>
    where
        T: Send + 'static,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        if self.threads.get().is_none() {
            let made = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(self.partitions)
                .thread_name(self.name)
                .enable_all()
                .build()
                .map_err(Error::store)?;
            if let Err(second) = self.threads.set(made) {
                second.shutdown_background();
            }
        }
        let threads = self
            .threads
            .get()
            .ok_or_else(|| Error::store("no query threads"))?;
        run_on(threads.handle(), work).await
    }

    pub(crate) async fn permit(&self) -> Result<SemaphorePermit<'_>> {
        self.permits
            .acquire()
            .await
            .map_err(|_| Error::store("query semaphore closed"))
    }

    pub(crate) fn config(&self) -> SessionConfig {
        SessionConfig::new().with_target_partitions(self.partitions)
    }

    /// An empty session held to the lane's limits. Without its permit: that is for
    /// queries of the warehouse, which a slow one of something else should not stop.
    pub fn session(&self) -> Result<SessionContext> {
        Ok(SessionContext::new_with_config_rt(
            self.config(),
            self.runtime()?,
        ))
    }

    /// A runtime that draws on the lane's memory. Made per query because of the disk
    /// limit: how much may be spilled depends on how much is free right now.
    pub(crate) fn runtime(&self) -> Result<Arc<RuntimeEnv>> {
        // Spilling the last free space would stop ingest, so a query gets a quarter.
        let root = self.spill_dir.ancestors().find(|p| p.exists());
        let free = root.and_then(free_bytes).unwrap_or(u64::MAX);
        let spill = self.spill_max.min(free / 4);
        // DataFusion makes the directory, and only when it spills.
        let disk = if spill == 0 {
            DiskManagerBuilder::default().with_mode(DiskManagerMode::Disabled)
        } else {
            DiskManagerBuilder::default()
                .with_mode(DiskManagerMode::Directories(vec![self.spill_dir.clone()]))
                .with_max_temp_directory_size(spill)
        };
        RuntimeEnvBuilder::new()
            .with_memory_pool(self.pool.clone())
            .with_disk_manager_builder(disk)
            .build_arc()
            .map_err(Error::store)
    }

    /// Run `df` and keep at most `cap` of the result.
    pub async fn collect_capped(&self, df: DataFrame, cap: ResultCap) -> Result<Capped> {
        // The limit in the plan is what makes this cheap: a scan stops early and a
        // sort keeps only the top rows. One row over, to know that there was more.
        // EXPLAIN takes no limit, and is short.
        let df = match df.logical_plan() {
            LogicalPlan::Explain(_) | LogicalPlan::Analyze(_) => df,
            _ => df
                .limit(0, Some(cap.rows.saturating_add(1)))
                .map_err(|e| self.error(e))?,
        };
        let mut stream = df.execute_stream().await.map_err(|e| self.error(e))?;
        let mut out = Capped::default();
        let (mut rows, mut bytes) = (0, 0);
        while let Some(batch) = stream.next().await {
            let batch = batch.map_err(|e| self.error(e))?;
            let (take, cut) = fit(&batch, cap.rows - rows, cap.bytes - bytes);
            // An empty result keeps one batch, for its column names.
            if take > 0 || out.batches.is_empty() {
                let batch = batch.slice(0, take);
                rows += take;
                bytes = cap.bytes.min(bytes + batch_bytes(&batch));
                out.batches.push(batch);
            }
            if cut.is_some() {
                out.cut = cut;
                break;
            }
        }
        Ok(out)
    }

    /// Run `df` and return all of it, or an error if that is more than the lane's
    /// memory. For callers that compute on the result: half an answer would be wrong
    /// without anyone noticing.
    pub async fn collect(&self, df: DataFrame) -> Result<Vec<RecordBatch>> {
        let mut stream = df.execute_stream().await.map_err(|e| self.error(e))?;
        let mut out = Vec::new();
        let mut bytes = 0u64;
        while let Some(batch) = stream.next().await {
            let batch = batch.map_err(|e| self.error(e))?;
            bytes += batch_bytes(&batch) as u64;
            if bytes > self.memory {
                return Err(Error::QueryLimit(format!(
                    "the result is larger than the {} MB a query may take (query.memory_mb): \
                     narrow the time range, select fewer columns or add a LIMIT",
                    self.memory / MB
                )));
            }
            out.push(batch);
        }
        Ok(out)
    }

    /// A DataFusion error, with the one a caller can do something about put so that
    /// they can. The text names no table or path: it goes to API clients as it is.
    pub fn error(&self, e: DataFusionError) -> Error {
        if matches!(e.find_root(), DataFusionError::ResourcesExhausted(_)) {
            tracing::warn!(error = %e, "query stopped at its memory or spill limit");
            return Error::QueryLimit(format!(
                "the query needs more than the {} MB of memory and the temporary disk space a \
                 query may take (query.memory_mb, query.spill_max_mb): narrow the time range, \
                 select fewer columns or group into fewer rows",
                self.memory / MB
            ));
        }
        Error::store(e)
    }
}

/// How many rows of `batch` fit in `rows` and `bytes`, and which of the two ended it.
fn fit(batch: &RecordBatch, rows: usize, bytes: usize) -> (usize, Option<Cut>) {
    let n = batch.num_rows();
    let (take, cut) = if n > rows {
        (rows, Some(Cut::Rows))
    } else {
        (n, None)
    };
    if batch_bytes(&batch.slice(0, take)) <= bytes {
        return (take, cut);
    }
    // Sizes only grow with the row count, so the last row that fits is a bisection
    // away. A batch of 8192 rows is 13 steps, and this happens once per query.
    let (mut lo, mut hi) = (0, take);
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if batch_bytes(&batch.slice(0, mid)) <= bytes {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    (lo, Some(Cut::Bytes))
}

/// The bytes of the rows in `batch`, not of the buffers behind it: a slice of five rows
/// keeps its whole batch alive and would count as all of it.
fn batch_bytes(batch: &RecordBatch) -> usize {
    batch.columns().iter().map(|c| column_bytes(c)).sum()
}

fn column_bytes(c: &dyn Array) -> usize {
    use datafusion::arrow::array::AsArray;
    use datafusion::arrow::datatypes::DataType;
    match c.data_type() {
        // A view array's slice size leaves out the text the views point at.
        DataType::Utf8View => c
            .as_string_view()
            .iter()
            .map(|s| 16 + s.map_or(0, str::len))
            .sum(),
        DataType::BinaryView => c
            .as_binary_view()
            .iter()
            .map(|s| 16 + s.map_or(0, <[u8]>::len))
            .sum(),
        // Nested types may hold views further in; the whole buffer is the safe answer.
        t if t.is_nested() => c.get_array_memory_size(),
        _ => c
            .to_data()
            .get_slice_memory_size()
            .unwrap_or_else(|_| c.get_array_memory_size()),
    }
}

/// CPU budget for an analytical query. Reserving at least half the logical
/// cores where possible prevents warehouse work from monopolising the process.
pub(crate) fn query_partitions(available: usize) -> usize {
    (available / 2).max(1)
}

fn partitions_within(partitions: usize, memory: u64) -> usize {
    partitions.min((memory / PARTITION_MEMORY) as usize).max(1)
}

/// What a spill directory's name starts with; the pid of its process follows.
const SPILL_PREFIX: &str = "query-spill-";

/// A directory for this process beside the state database, after clearing away those of
/// processes that no longer run. A daemon that is killed while a sort is spilling cleans
/// up nothing, and what kills it is often the memory shortage that made it spill.
fn spill_dir(cfg: &Config) -> PathBuf {
    static OWN: Once = Once::new();
    let base = match cfg.store.state_db.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let own = base.join(format!("{SPILL_PREFIX}{}", std::process::id()));
    // In a container every run has the same pid, so a directory with ours on it is from
    // the previous run the first time and in use after that: a follower opens the store
    // again for each snapshot.
    OWN.call_once(|| remove(&own));
    sweep(base);
    own
}

fn sweep(base: &Path) {
    for dir in std::fs::read_dir(base).into_iter().flatten().flatten() {
        let name = dir.file_name();
        let pid = name.to_str().and_then(|n| n.strip_prefix(SPILL_PREFIX));
        let gone = pid
            .and_then(|p| p.parse::<u32>().ok())
            .is_some_and(|p| p != std::process::id() && !is_running(p));
        if gone {
            remove(&dir.path());
        }
    }
}

fn remove(dir: &Path) {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {
            tracing::info!(dir = %dir.display(), "removed query spill files left by an earlier run")
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(dir = %dir.display(), error = %e, "query spill files not removed")
        }
    }
}

/// Where that cannot be told the answer is yes, and the files stay.
fn is_running(pid: u32) -> bool {
    !Path::new("/proc/self").exists() || Path::new("/proc").join(pid.to_string()).exists()
}

/// The memory this process can use: the machine's, or its cgroup's limit when that is
/// lower, as it is in a container.
fn visible_memory() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let total = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        * 1024;
    let group = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let group = group
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .unwrap_or_default();
    // A limit on any level above counts as well.
    let limit = Path::new("/sys/fs/cgroup")
        .join(group)
        .ancestors()
        .take_while(|p| p.starts_with("/sys/fs/cgroup"))
        .filter_map(|p| {
            let max = std::fs::read_to_string(p.join("memory.max")).ok()?;
            max.trim().parse::<u64>().ok()
        })
        .min();
    Some(limit.map_or(total, |l| l.min(total)))
}

/// Free bytes on the filesystem holding `path`, via `statvfs`. `None` when the call
/// fails — reporting 0 free would trigger a false disk-full alarm.
pub fn free_bytes(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is a valid NUL-terminated path and `stat` is a
        // freshly-zeroed, correctly-sized libc::statvfs the call fills in.
        unsafe {
            let mut stat: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut stat) != 0 {
                return None;
            }
            Some(stat.f_bavail as u64 * stat.f_frsize as u64)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_parallelism_reserves_cpu_headroom() {
        assert_eq!(query_partitions(1), 1);
        assert_eq!(query_partitions(2), 1);
        assert_eq!(query_partitions(3), 1);
        assert_eq!(query_partitions(4), 2);
        assert_eq!(query_partitions(32), 16);
    }

    #[test]
    fn a_query_does_not_split_its_memory_into_useless_parts() {
        assert_eq!(partitions_within(16, 256 * MB), 4);
        assert_eq!(partitions_within(16, 8192 * MB), 16);
        assert_eq!(partitions_within(16, MB), 1);
    }

    fn lane(dir: &Path, memory: u64, spill_max: u64) -> Lane {
        Lane {
            name: "garmr-test",
            threads: &QUERY_THREADS,
            permits: Semaphore::new(1),
            pool: Arc::new(FairSpillPool::new(memory as usize)),
            memory,
            partitions: partitions_within(2, memory),
            spill_dir: dir.join("query-spill-1"),
            spill_max,
        }
    }

    async fn df(lane: &Lane, sql: &str) -> DataFrame {
        lane.session().unwrap().sql(sql).await.unwrap()
    }

    /// 200 000 rows of 400 characters, about 80 MB.
    const WIDE: &str =
        "SELECT value, repeat(CAST(value % 1000 AS VARCHAR) || '-', 100) AS m FROM generate_series(1, 200000)";

    fn rows(batches: &[RecordBatch]) -> usize {
        batches.iter().map(|b| b.num_rows()).sum()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_result_stops_at_the_row_and_the_byte_limit() {
        let dir = tempfile::tempdir().unwrap();
        let lane = lane(dir.path(), 64 * MB, 0);
        let cap = |rows, bytes| ResultCap { rows, bytes };

        let got = lane
            .collect_capped(df(&lane, WIDE).await, cap(5000, usize::MAX))
            .await
            .unwrap();
        assert_eq!((rows(&got.batches), got.cut), (5000, Some(Cut::Rows)));

        // Wide rows reach the byte limit long before the row limit.
        let got = lane
            .collect_capped(df(&lane, WIDE).await, cap(5000, 100_000))
            .await
            .unwrap();
        assert_eq!(got.cut, Some(Cut::Bytes));
        let bytes: usize = got.batches.iter().map(batch_bytes).sum();
        assert!(bytes <= 100_000, "{bytes}");
        assert!(rows(&got.batches) > 100, "{}", rows(&got.batches));

        // Exactly the limit is a whole result, not a cut one.
        let small = format!("{WIDE} LIMIT 7");
        let got = lane
            .collect_capped(df(&lane, &small).await, cap(7, usize::MAX))
            .await
            .unwrap();
        assert_eq!((rows(&got.batches), got.cut), (7, None));

        // EXPLAIN is allowed by the read-only guard and does not take a limit.
        let explain = format!("EXPLAIN {WIDE}");
        let got = lane
            .collect_capped(df(&lane, &explain).await, cap(5000, usize::MAX))
            .await
            .unwrap();
        assert!(rows(&got.batches) > 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_sort_larger_than_memory_spills_and_one_without_disk_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let sql = format!("SELECT max(r) AS r, max(m) AS m FROM (SELECT m, row_number() OVER (ORDER BY m, value) AS r FROM ({WIDE}))");

        let spilling = lane(dir.path(), 64 * MB, 1024 * MB);
        let got = spilling.collect(df(&spilling, &sql).await).await.unwrap();
        assert_eq!(rows(&got), 1);
        // It really went to disk, or the limit was never reached and this shows nothing.
        assert!(dir.path().join("query-spill-1").exists());

        let no_disk = lane(dir.path(), 64 * MB, 0);
        let err = no_disk.collect(df(&no_disk, &sql).await).await.unwrap_err();
        assert!(matches!(err, Error::QueryLimit(_)), "{err}");
        assert!(err.to_string().contains("narrow the time range"), "{err}");
    }

    /// The test's own runtime has one thread, so if the query were on it nothing else
    /// would run, the timeout included.
    #[tokio::test]
    async fn a_query_that_never_lets_go_does_not_hold_up_its_caller() {
        let dir = tempfile::tempdir().unwrap();
        let lane = lane(dir.path(), 64 * MB, 0);
        let stuck = lane.run(async {
            std::thread::sleep(std::time::Duration::from_secs(5));
            Ok(())
        });
        let start = std::time::Instant::now();
        let waited = tokio::time::timeout(std::time::Duration::from_millis(50), stuck).await;
        assert!(waited.is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(4));
    }

    #[test]
    fn spill_files_of_a_killed_process_are_cleared_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        // A pid above the kernel's maximum is certain not to run; pid 1 always does.
        for name in [
            "query-spill-4194305",
            "query-spill-1",
            "query-spill-x",
            "other",
        ] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        sweep(dir.path());
        let left = |name: &str| dir.path().join(name).exists();
        assert!(!left("query-spill-4194305"));
        assert!(left("query-spill-1") && left("query-spill-x") && left("other"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_whole_result_that_is_too_large_is_an_error_and_not_a_part() {
        let dir = tempfile::tempdir().unwrap();
        let lane = lane(dir.path(), 16 * MB, 0);
        let err = lane.collect(df(&lane, WIDE).await).await.unwrap_err();
        assert!(matches!(err, Error::QueryLimit(_)), "{err}");
    }
}
