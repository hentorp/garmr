// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! garmr watching itself: when it stops doing its job, somebody hears about it.
//!
//! A SOC that has gone quiet looks exactly like a quiet night. The log said
//! "append failed" for hours, the disk filled up, the scheduled backup had been
//! failing for weeks, and nobody knew, because nobody reads the log of the tool
//! that reads the logs. So the conditions below go out through the same channels
//! as the cases, and the console shows them for as long as they last.
//!
//! Each problem is announced once when it appears, again once a day while it
//! lasts, and once more when it is over.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use garmr_agent::{Notice, Notifier};
use garmr_store::Store;
use serde::Serialize;

const TICK: Duration = Duration::from_secs(60);
/// A problem that lasts is announced again this often.
const REMIND_AFTER: chrono::Duration = chrono::Duration::hours(24);
/// Below this the next write may be the one that fails.
const DISK_CRITICAL_PERCENT: u64 = 5;
/// A single failed rebuild is retried on its own; several in a row are not a blip.
const COMPACTION_FAILURES: u64 = 2;
/// Starting takes some room: what a compaction left is cleared away, and every database
/// is checked.
const ROOM_TO_START: u64 = 256 << 20;
/// Time enough to renew by hand. An automatic renewal comes before it and is silent.
const CERTIFICATE_WARNING: chrono::Duration = chrono::Duration::days(14);

/// What the running daemon reports about itself as it goes.
#[derive(Default)]
struct Signals {
    /// When events were last stored.
    stored_at: Option<DateTime<Utc>>,
    /// The error of the latest failed write, cleared by the next one that works.
    store_error: Option<String>,
    /// The error of the latest scheduled backup, if it failed.
    backup_error: Option<String>,
    backup_at: Option<DateTime<Utc>>,
}

static SIGNALS: LazyLock<Mutex<Signals>> = LazyLock::new(Default::default);
static NOTIFIER: OnceLock<Arc<Notifier>> = OnceLock::new();
static PROBLEMS: LazyLock<Mutex<Vec<Problem>>> = LazyLock::new(Default::default);

fn signals() -> std::sync::MutexGuard<'static, Signals> {
    SIGNALS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The pipeline stored a batch, or could not.
pub(crate) fn store_outcome(outcome: Result<(), &str>) {
    let mut s = signals();
    match outcome {
        Ok(()) => {
            s.stored_at = Some(Utc::now());
            s.store_error = None;
        }
        Err(e) => s.store_error = Some(e.to_string()),
    }
}

/// There is a backup from before this process started.
pub(crate) fn backup_found(at: DateTime<Utc>) {
    signals().backup_at = Some(at);
}

/// When the latest scheduled backup was taken, and why the one after it failed.
pub(crate) fn latest_backup() -> (Option<DateTime<Utc>>, Option<String>) {
    let s = signals();
    (s.backup_at, s.backup_error.clone())
}

/// A scheduled backup finished, or failed.
pub(crate) fn backup_outcome(outcome: Result<(), &str>) {
    let mut s = signals();
    match outcome {
        Ok(()) => {
            s.backup_at = Some(Utc::now());
            s.backup_error = None;
        }
        Err(e) => s.backup_error = Some(e.to_string()),
    }
}

/// The channels of the running daemon. `None` where nothing is announced: on a
/// read replica, and in a one-shot command.
pub(crate) fn notifier() -> Option<Arc<Notifier>> {
    NOTIFIER.get().cloned()
}

/// What is wrong right now, for the console.
pub(crate) fn current() -> Vec<Problem> {
    PROBLEMS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Severity {
    /// garmr still works, but will not for long.
    Warning,
    /// Events are being lost or refused.
    Critical,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Problem {
    /// Names the condition, not its wording, so that a changed number is the same
    /// problem and not a new one.
    pub key: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// What to do about it.
    pub action: String,
    pub since: DateTime<Utc>,
}

/// Everything the conditions are judged on.
#[derive(Debug, Clone, Default)]
struct Reading {
    now: DateTime<Utc>,
    started_at: DateTime<Utc>,
    disks: Vec<Disk>,
    stored_at: Option<DateTime<Utc>>,
    /// Has this installation ever stored an event?
    has_events: bool,
    store_error: Option<String>,
    /// Failed rebuilds of the events table since the last one that worked.
    compaction_failures: u64,
    backup: Option<Backup>,
    /// Settings in the configuration file that mean nothing.
    unknown_settings: Vec<String>,
    /// How many detection rules are loaded.
    rules: usize,
    /// When garmr's own TLS certificate stops being valid.
    certificate: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct Backup {
    every: chrono::Duration,
    at: Option<DateTime<Utc>>,
    error: Option<String>,
}

/// One file system garmr writes to.
#[derive(Debug, Clone, PartialEq)]
struct Disk {
    path: PathBuf,
    space: Space,
}

/// The operator's limits, from `[route]`.
#[derive(Debug, Clone, Copy)]
struct Limits {
    quiet_minutes: u64,
    disk_free_percent: u64,
}

fn judge(r: &Reading, limits: Limits) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut add = |key: String, severity, title: String, detail: String, action: &str| {
        problems.push(Problem {
            key,
            severity,
            title,
            detail,
            action: action.to_string(),
            since: r.now,
        });
    };

    if let Some(e) = &r.store_error {
        add(
            "store".into(),
            Severity::Critical,
            "Events cannot be stored".into(),
            format!("garmr refuses what it is sent until writing works again: {e}"),
            "Check the disk and the file permissions of the data directory, then the garmr log.",
        );
    } else if limits.quiet_minutes > 0 && r.has_events {
        // Since the start at the latest: right after a restart there is nothing
        // to hold against the log sources yet.
        let last = r.stored_at.unwrap_or(r.started_at).max(r.started_at);
        let quiet = r.now - last;
        if quiet >= chrono::Duration::minutes(limits.quiet_minutes as i64) {
            add(
                "quiet".into(),
                Severity::Critical,
                "No events are coming in".into(),
                format!(
                    "Nothing has been received for {} minutes, so nothing is being detected.",
                    quiet.num_minutes()
                ),
                "Check the log collectors and the network path to garmr's ingest address.",
            );
        }
    }

    for disk in &r.disks {
        let Space { free, total } = disk.space;
        if total == 0 {
            continue;
        }
        let percent = free.saturating_mul(100) / total;
        let facts = format!(
            "{} of {} are free ({percent} %) on the disk that holds {}.",
            bytes(free),
            bytes(total),
            disk.path.display()
        );
        let action = "Free some space, add disk, or shorten the retention ([retention]).";
        if percent < DISK_CRITICAL_PERCENT {
            add(
                format!("disk:{}", disk.path.display()),
                Severity::Critical,
                "The disk is almost full".into(),
                format!("{facts} When it is full, garmr can store no more events."),
                action,
            );
        } else if percent < limits.disk_free_percent {
            add(
                format!("disk:{}", disk.path.display()),
                Severity::Warning,
                "The disk is filling up".into(),
                facts,
                action,
            );
        }
    }

    if r.compaction_failures >= COMPACTION_FAILURES {
        add(
            "compaction".into(),
            Severity::Warning,
            "Compacting the events keeps failing".into(),
            format!(
                "The last {} attempts failed. The data grows faster and searches slow down.",
                r.compaction_failures
            ),
            "Look for \"compaction failed\" in the garmr log. Too little free disk is the usual cause.",
        );
    }

    if let Some(until) = r.certificate {
        let left = until - r.now;
        let date = until.format("%Y-%m-%d %H:%M UTC");
        let action = "Renew the certificate in [tls] cert_file. garmr takes the new one into use \
                      within half a minute, without a restart.";
        if left <= chrono::Duration::zero() {
            add(
                "certificate".into(),
                Severity::Critical,
                "garmr's certificate has expired".into(),
                format!(
                    "It was valid until {date}. Log sources that check it no longer send anything."
                ),
                action,
            );
        } else if left < CERTIFICATE_WARNING {
            add(
                "certificate".into(),
                Severity::Warning,
                "garmr's certificate is about to expire".into(),
                format!(
                    "It is valid until {date}. After that, log sources that check it stop sending."
                ),
                action,
            );
        }
    }
    if r.rules == 0 {
        add(
            "rules".into(),
            Severity::Critical,
            "No detection rules are loaded".into(),
            "Events are stored and can be searched, but none of them opens a case.".into(),
            "Check [detect] rules_dir in the configuration: it has to hold the Sigma rules.",
        );
    }
    if !r.unknown_settings.is_empty() {
        add(
            "settings".into(),
            Severity::Warning,
            "The configuration has settings garmr does not know".into(),
            format!("These do nothing: {}.", r.unknown_settings.join(", ")),
            "Correct the name or remove it. garmr.example.toml has every setting there is.",
        );
    }

    if let Some(b) = &r.backup {
        let last = b.at.unwrap_or(r.started_at);
        if let Some(e) = &b.error {
            add(
                "backup".into(),
                Severity::Warning,
                "The scheduled backup failed".into(),
                format!("There is no fresh copy to restore from: {e}"),
                "Check the backup directory ([backup] dir) and its free space.",
            );
        } else if r.now - last > b.every * 2 {
            add(
                "backup".into(),
                Severity::Warning,
                "The scheduled backup is late".into(),
                format!(
                    "The last one finished {}.",
                    match b.at {
                        Some(at) => at.format("%Y-%m-%d %H:%M UTC").to_string(),
                        None => "before garmr was started".to_string(),
                    }
                ),
                "Look for \"backup\" in the garmr log.",
            );
        }
    }
    problems
}

/// Remembers what has been announced.
#[derive(Default)]
struct Watch {
    open: BTreeMap<String, (Problem, DateTime<Utc>)>,
}

impl Watch {
    /// Take in what is wrong now. Returns what to tell people.
    fn update(&mut self, problems: Vec<Problem>, now: DateTime<Utc>) -> Vec<Notice> {
        let mut notices = Vec::new();
        let mut open = BTreeMap::new();
        for mut problem in problems {
            let mut told_at = now;
            let mut announce = true;
            if let Some((before, told)) = self.open.remove(&problem.key) {
                problem.since = before.since;
                // Worse than what was said: say so at once.
                if problem.severity <= before.severity && now - told < REMIND_AFTER {
                    (announce, told_at) = (false, told);
                }
            }
            if announce {
                notices.push(Notice {
                    subject: format!("garmr: {}", problem.title),
                    body: format!(
                        "{}\n{}\n\nWhat to do: {}\nSince: {}",
                        problem.title,
                        problem.detail,
                        problem.action,
                        problem.since.format("%Y-%m-%d %H:%M UTC"),
                    ),
                    page: problem.severity == Severity::Critical,
                });
            }
            open.insert(problem.key.clone(), (problem, told_at));
        }
        // Whatever is left was open and no longer is.
        for (problem, _) in std::mem::take(&mut self.open).into_values() {
            notices.push(Notice {
                subject: format!("garmr: over — {}", problem.title),
                body: format!(
                    "This is over: {}\nIt lasted from {} to {}.",
                    problem.title,
                    problem.since.format("%Y-%m-%d %H:%M UTC"),
                    now.format("%Y-%m-%d %H:%M UTC"),
                ),
                // Whoever was paged about it should hear that it is over.
                page: problem.severity == Severity::Critical,
            });
        }
        self.open = open;
        notices
    }

    fn open(&self) -> Vec<Problem> {
        let mut problems: Vec<Problem> = self.open.values().map(|(p, _)| p.clone()).collect();
        problems.sort_by_key(|p| (std::cmp::Reverse(p.severity), p.since));
        problems
    }
}

/// Run the watch for as long as the process lives.
pub(crate) fn spawn(
    cfg: garmr_core::Config,
    store: Store,
    notifier: Arc<Notifier>,
    rules: Arc<crate::rules::LiveRules>,
) {
    let _ = NOTIFIER.set(notifier.clone());
    tokio::spawn(async move {
        let started_at = Utc::now();
        let limits = Limits {
            quiet_minutes: cfg.route.alert_quiet_minutes,
            disk_free_percent: cfg.route.alert_disk_free_percent.min(99),
        };
        let unknown_settings = cfg.unknown_settings(&crate::config_store::base_config_path());
        let mut watch = Watch::default();
        let mut compaction = Failures::default();
        let stored_before = store
            .events
            .sql("SELECT 1 FROM events LIMIT 1")
            .await
            .is_ok_and(|batches| batches.iter().any(|b| b.num_rows() > 0));
        let state = store.state.clone();
        drop(store);
        loop {
            tokio::time::sleep(TICK).await;
            restart_if_given_up(&cfg, &state, &notifier).await;
            let disks = {
                let cfg = cfg.clone();
                tokio::task::spawn_blocking(move || disks(&cfg))
                    .await
                    .unwrap_or_default()
            };
            let runs = &garmr_core::metrics::registry().compaction_runs_total;
            let reading = {
                let s = signals();
                Reading {
                    now: Utc::now(),
                    started_at,
                    disks,
                    stored_at: s.stored_at,
                    has_events: stored_before || s.stored_at.is_some(),
                    store_error: s.store_error.clone(),
                    compaction_failures: compaction.since_ok(
                        runs.count(&[("outcome", "failed")]),
                        runs.count(&[("outcome", "ok")]),
                    ),
                    backup: (cfg.backup.interval_secs > 0).then(|| Backup {
                        every: chrono::Duration::seconds(
                            cfg.backup.interval_secs.min(u32::MAX.into()) as i64,
                        ),
                        at: s.backup_at,
                        error: s.backup_error.clone(),
                    }),
                    unknown_settings: unknown_settings.clone(),
                    rules: rules.detector().rule_count(),
                    certificate: cfg
                        .tls
                        .as_ref()
                        .and_then(|tls| garmr_ingest::tls::expires(&tls.cert_file)),
                }
            };
            let notices = watch.update(judge(&reading, limits), reading.now);
            *PROBLEMS.lock().unwrap_or_else(|e| e.into_inner()) = watch.open();
            for notice in notices {
                tracing::warn!(page = notice.page, "{}", notice.subject);
                notifier.deliver_notice(&notice).await;
            }
        }
    });
}

/// End the process when a database refuses every write, so that it is started again with
/// the database opened anew. Not while the disk is still full: then that is what has to
/// be seen to, and being down helps nobody.
async fn restart_if_given_up(
    cfg: &garmr_core::Config,
    state: &garmr_store::state::StateStore,
    notifier: &Notifier,
) {
    let state = state.clone();
    let gave_up = tokio::task::spawn_blocking(move || state.has_given_up())
        .await
        .unwrap_or(false)
        || signals()
            .store_error
            .as_deref()
            .is_some_and(garmr_store::state::says_given_up);
    if !gave_up {
        return;
    }
    let full = [&cfg.store.state_db, &cfg.store.warehouse_dir]
        .into_iter()
        .filter_map(|path| space(path))
        .any(|s| s.free < ROOM_TO_START);
    if full {
        return;
    }
    tracing::error!(
        "a database stopped accepting writes after an earlier failure — exiting so supervision restarts us"
    );
    notifier
        .deliver_notice(&Notice {
            subject: "garmr restarts itself".into(),
            body: "An earlier write failed, probably because the disk was full, and a database \
                   has refused all writes since. There is room again, so garmr starts over. \
                   Nothing that a log source was told has been stored is lost. If this message \
                   comes again, look for disk errors in the system log."
                .into(),
            page: true,
        })
        .await;
    std::process::exit(70);
}

/// Turns two running totals into "how many failures since the last success".
#[derive(Default)]
struct Failures {
    failed_at_ok: u64,
    ok: u64,
}

impl Failures {
    fn since_ok(&mut self, failed: u64, ok: u64) -> u64 {
        if ok > self.ok {
            self.ok = ok;
            self.failed_at_ok = failed;
        }
        failed - self.failed_at_ok.min(failed)
    }
}

/// The file systems garmr writes to, each once.
fn disks(cfg: &garmr_core::Config) -> Vec<Disk> {
    let mut paths = vec![
        cfg.store.warehouse_dir.clone(),
        cfg.store.state_db.clone(),
        cfg.store.search_dir.clone(),
    ];
    if cfg.audit.enabled {
        paths.push(cfg.audit.dir.clone());
    }
    if cfg.retention.enabled {
        paths.push(cfg.retention.cold_dir.clone());
    }
    if cfg.backup.interval_secs > 0 {
        paths.push(cfg.backup.dir.clone());
    }
    let mut seen = Vec::new();
    let mut disks = Vec::new();
    for path in paths {
        let Some(device) = device_of(&path) else {
            continue; // not created yet
        };
        if seen.contains(&device) {
            continue;
        }
        seen.push(device);
        let Some(space) = space(&path) else { continue };
        disks.push(Disk { path, space });
    }
    disks
}

fn device_of(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(std::fs::metadata(path).ok()?.dev())
}

/// Room on a file system, in bytes, as an ordinary user sees it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Space {
    pub free: u64,
    pub total: u64,
}

/// `None` when the file system will not say: a zero would be a false alarm.
pub(crate) fn space(path: &Path) -> Option<Space> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c` is a valid NUL-terminated path and `stat` is a freshly zeroed,
    // correctly sized libc::statvfs that the call fills in.
    let stat = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut stat) != 0 {
            return None;
        }
        stat
    };
    let unit = stat.f_frsize as u64;
    let free = stat.f_bavail as u64 * unit;
    Some(Space {
        free,
        // What root alone may use is not there for garmr, so it is not counted.
        total: (stat.f_blocks as u64 - stat.f_bfree as u64) * unit + free,
    })
}

fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        quiet_minutes: 60,
        disk_free_percent: 15,
    };
    const GIB: u64 = 1 << 30;

    fn at(minutes: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + minutes * 60, 0).unwrap()
    }

    /// A day after the start, with everything in order.
    fn healthy() -> Reading {
        Reading {
            now: at(24 * 60),
            started_at: at(0),
            disks: vec![disk(100, 200)],
            stored_at: Some(at(24 * 60 - 1)),
            has_events: true,
            rules: 70,
            ..Default::default()
        }
    }

    #[test]
    fn a_certificate_is_a_problem_two_weeks_before_it_ends() {
        let severity = |days: i64| {
            let mut r = healthy();
            r.certificate = Some(r.now + chrono::Duration::days(days));
            judge(&r, LIMITS).first().map(|p| p.severity)
        };
        assert_eq!(severity(30), None);
        assert_eq!(severity(13), Some(Severity::Warning));
        assert_eq!(severity(0), Some(Severity::Critical));
    }

    #[test]
    fn a_configuration_that_does_not_do_what_it_says_is_a_problem() {
        let keys =
            |r: &Reading| -> Vec<String> { judge(r, LIMITS).into_iter().map(|p| p.key).collect() };
        assert!(keys(&healthy()).is_empty());
        let mut r = healthy();
        r.unknown_settings = vec!["detect.ruls_dir".into()];
        r.rules = 0;
        assert_eq!(keys(&r), ["rules", "settings"]);
        assert!(judge(&r, LIMITS)[1].detail.contains("detect.ruls_dir"));
    }

    fn disk(free: u64, total: u64) -> Disk {
        Disk {
            path: "/data".into(),
            space: Space {
                free: free * GIB,
                total: total * GIB,
            },
        }
    }

    fn keys(r: &Reading) -> Vec<(String, Severity)> {
        judge(r, LIMITS)
            .into_iter()
            .map(|p| (p.key, p.severity))
            .collect()
    }

    #[test]
    fn nothing_is_wrong_when_all_is_well() {
        assert!(judge(&healthy(), LIMITS).is_empty());
    }

    #[test]
    fn an_hour_without_events_is_a_problem_only_where_there_were_events() {
        let mut r = healthy();
        r.stored_at = Some(at(24 * 60 - 60));
        assert_eq!(keys(&r), [("quiet".to_string(), Severity::Critical)]);
        // Right after a restart: the last event was long ago, the start was not.
        r.started_at = at(24 * 60 - 5);
        r.stored_at = None;
        assert!(keys(&r).is_empty());
        // A new installation that nobody has connected anything to.
        let mut r = healthy();
        (r.stored_at, r.has_events) = (None, false);
        assert!(keys(&r).is_empty());
    }

    #[test]
    fn a_failed_write_hides_the_silence_it_causes() {
        let mut r = healthy();
        r.stored_at = Some(at(0));
        r.store_error = Some("No space left on device".into());
        let problems = judge(&r, LIMITS);
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].key, "store");
        assert!(problems[0].detail.contains("No space left"));
    }

    #[test]
    fn the_disk_is_judged_by_its_free_share() {
        let with = |d: Disk| {
            let mut r = healthy();
            r.disks = vec![d];
            keys(&r)
        };
        let key = "disk:/data".to_string();
        assert_eq!(with(disk(9, 200)), [(key.clone(), Severity::Critical)]);
        assert_eq!(with(disk(29, 200)), [(key, Severity::Warning)]);
        assert!(with(disk(31, 200)).is_empty());
    }

    #[test]
    fn a_backup_is_late_after_two_intervals_and_failed_at_once() {
        let mut r = healthy();
        let backup = |at, error: Option<&str>| {
            Some(Backup {
                every: chrono::Duration::hours(6),
                at,
                error: error.map(String::from),
            })
        };
        r.backup = backup(Some(at(13 * 60)), None);
        assert!(keys(&r).is_empty());
        r.backup = backup(Some(at(11 * 60)), None);
        assert_eq!(keys(&r)[0].0, "backup");
        r.backup = backup(Some(at(24 * 60)), Some("disk full"));
        assert!(judge(&r, LIMITS)[0].detail.contains("disk full"));
    }

    #[test]
    fn a_problem_is_announced_once_then_daily_then_when_it_is_over() {
        let mut watch = Watch::default();
        let mut r = healthy();
        r.disks = vec![disk(29, 200)];
        let tick = |watch: &mut Watch, r: &mut Reading, minutes: i64| {
            r.now = at(minutes);
            r.stored_at = Some(r.now);
            watch.update(judge(r, LIMITS), r.now)
        };
        let first = tick(&mut watch, &mut r, 0);
        assert_eq!(first.len(), 1);
        assert!(!first[0].page);
        assert!(first[0].body.contains("29.0 GiB of 200.0 GiB"));
        r.disks = vec![disk(28, 200)];
        assert!(tick(&mut watch, &mut r, 1).is_empty(), "the same problem");
        assert_eq!(watch.open()[0].since, at(0));

        r.disks = vec![disk(5, 200)];
        let worse = tick(&mut watch, &mut r, 2);
        assert!(worse[0].page, "worse: said at once, and it pages");
        assert!(tick(&mut watch, &mut r, 3).is_empty());
        assert_eq!(
            tick(&mut watch, &mut r, 2 + 24 * 60).len(),
            1,
            "a day later"
        );

        r.disks = vec![disk(100, 200)];
        let over = tick(&mut watch, &mut r, 3 + 24 * 60);
        assert_eq!(over.len(), 1);
        assert!(over[0].subject.contains("over"));
        assert!(watch.open().is_empty());
        assert!(tick(&mut watch, &mut r, 4 + 24 * 60).is_empty());
    }

    #[test]
    fn failures_count_from_the_last_success() {
        let mut f = Failures::default();
        assert_eq!(f.since_ok(0, 0), 0);
        assert_eq!(f.since_ok(2, 0), 2);
        assert_eq!(f.since_ok(2, 1), 0);
        assert_eq!(f.since_ok(3, 1), 1);
    }

    #[test]
    fn a_real_file_system_has_room() {
        let s = space(&std::env::temp_dir()).unwrap();
        assert!(s.total > 0 && s.free <= s.total);
        assert!(space(Path::new("/no/such/place")).is_none());
        assert_eq!(bytes(1536), "1.5 KiB");
    }
}
