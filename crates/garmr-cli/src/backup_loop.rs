// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The scheduled backup, taken while garmr runs.
//!
//! It has to be made here, in the daemon: redb locks the state database for the process
//! that has it open, so no other command can read it meanwhile.
//!
//! The three stores have no transaction in common. What makes the image one that can be
//! restored is the order they are captured in:
//!
//! 1. The events are pinned ([`garmr_store::Pin`]) and copied from the pin, so neither
//!    new events nor a compaction touch them however long it takes.
//! 2. The state is dumped in one read transaction, after the pin. The state says which
//!    events have been sealed into cold archives, and compaction then drops those from
//!    the events. Taken the other way round, the image could have lost the events
//!    without knowing about the archive that holds them.
//! 3. The cold archives, if wanted, after the state that lists them.
//! 4. The audit ledger last, so that it covers everything the others contain.
//!
//! An image is built under a name that ends in `.partial` and gets its real name when it
//! is complete, signed and on disk.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use garmr_core::backup::SignedBackup;
use garmr_core::BackupConfig;
use garmr_store::Store;

use crate::backup::{self, PARTIAL, STATE_DUMP};
use crate::watch::{space, Space};

/// A backup must leave this much of its file system free, in percent: one that fills
/// the disk garmr stores events on stops what it is there to protect.
const LEAVE_FREE_PERCENT: u64 = 5;

/// Start the schedule. Does nothing when `interval_secs` is 0.
pub(crate) fn spawn(cfg: garmr_core::Config, store: Store) {
    if cfg.backup.interval_secs == 0 {
        return;
    }
    // A faster schedule would spend the disk on backups instead of on events.
    let every = Duration::from_secs(cfg.backup.interval_secs.max(300));
    // Counted from the latest backup there is and not from the start, or a daily backup
    // of a service that restarts every night would never be made.
    let latest = list_images(&cfg.backup.dir)
        .into_iter()
        .filter(|image| !image.degraded)
        .map(|image| image.created_at_us)
        .max()
        .and_then(chrono::DateTime::from_timestamp_micros);
    let mut wait = match latest {
        Some(at) => {
            crate::watch::backup_found(at);
            let age = (chrono::Utc::now() - at).to_std().unwrap_or_default();
            every.saturating_sub(age)
        }
        None => Duration::ZERO,
    }
    // Starting up is busy enough.
    .max(Duration::from_secs(60));
    tracing::info!(
        every_secs = every.as_secs(),
        first_in_secs = wait.as_secs(),
        dir = %cfg.backup.dir.display(),
        keep = cfg.backup.keep,
        include_cold = cfg.backup.include_cold,
        "scheduled backups are on"
    );
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(wait).await;
            let started = tokio::time::Instant::now();
            let outcome = capture(&cfg, &store, space).await;
            let error = outcome.as_ref().err().map(|e| format!("{e:#}"));
            crate::watch::backup_outcome(error.as_deref().map_or(Ok(()), Err));
            if let Some(error) = error {
                tracing::error!(%error, "the scheduled backup FAILED; there is no fresh copy to restore from");
            }
            // One at a time, and the next one when it is due: a backup that takes longer
            // than the interval is followed by the next, not joined by it.
            wait = every.saturating_sub(started.elapsed());
        }
    });
}

/// How much room there is where a directory is.
type Room = fn(&Path) -> Option<Space>;

/// Take one backup, on threads that may block, and prune the older ones.
async fn capture(cfg: &garmr_core::Config, store: &Store, room: Room) -> Result<PathBuf> {
    let (cfg, store) = (cfg.clone(), store.clone());
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || runtime.block_on(run_once(&cfg, &store, room)))
        .await
        .context("the backup stopped unexpectedly")?
}

async fn run_once(cfg: &garmr_core::Config, store: &Store, room: Room) -> Result<PathBuf> {
    let started = std::time::Instant::now();
    let name = image_dir_name(chrono::Utc::now().timestamp_micros());
    let image = cfg.backup.dir.join(&name);
    // A backup is a complete copy of the data, so taking one is on the record.
    crate::audit::record_system(
        garmr_audit::action::BACKUP,
        "backup",
        &image.display().to_string(),
        "scheduled online backup",
    )?;
    std::fs::create_dir_all(&cfg.backup.dir)
        .with_context(|| format!("creating {}", cfg.backup.dir.display()))?;
    sweep_partial(&cfg.backup.dir);

    let partial = cfg.backup.dir.join(format!("{name}{PARTIAL}"));
    let outcome = build(cfg, store, &partial, room).await.and_then(|()| {
        std::fs::rename(&partial, &image)
            .with_context(|| format!("naming the finished backup {}", image.display()))
    });
    if let Err(e) = outcome {
        let _ = std::fs::remove_dir_all(&partial);
        return Err(e);
    }
    tracing::info!(
        dir = %image.display(),
        took_secs = started.elapsed().as_secs(),
        "backup taken"
    );
    prune(&cfg.backup);
    Ok(image)
}

async fn build(cfg: &garmr_core::Config, store: &Store, dir: &Path, room: Room) -> Result<()> {
    let pin = store.events.pin().await?;
    let cold = (cfg.backup.include_cold && cfg.retention.cold_dir.is_dir())
        .then_some(cfg.retention.cold_dir.as_path());
    let others = [
        Some(cfg.store.state_db.as_path()),
        cold,
        Some(&cfg.audit.dir),
    ];
    let others: u64 = others.into_iter().flatten().map(size_of).sum();
    check_room(&cfg.backup.dir, pin.bytes + others, room)?;

    // Everything garmr has collected, and the key its login cookies are made with.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;

    // The catalog first, and read at once: what it points at is read from the live
    // table, whose files are only certain to be there for a while yet.
    let warehouse = dir.join("warehouse");
    std::fs::create_dir(&warehouse)?;
    let catalog = "catalog.redb";
    std::fs::copy(pin.dir().join(catalog), warehouse.join(catalog))
        .context("copying the catalog of the events")?;
    std::fs::remove_file(pin.dir().join(catalog))?;
    let found =
        backup::read_warehouse_pin(&warehouse, &backup::absolute(&cfg.store.warehouse_dir)).await?;
    if found.snapshot_id != pin.snapshot_id.unwrap_or(-1) {
        bail!(
            "the copied catalog is at snapshot {} and the events were pinned at {:?}",
            found.snapshot_id,
            pin.snapshot_id
        );
    }
    backup::copy_tree(pin.dir(), &warehouse).context("copying the events")?;
    drop(pin);

    std::fs::create_dir(dir.join("state"))?;
    let mut dump = std::io::BufWriter::new(std::fs::File::create(dir.join(STATE_DUMP))?);
    store.state.dump_to(&mut dump)?;
    drop(dump);

    if let Some(cold) = cold {
        backup::copy_tree(cold, &dir.join("cold")).context("copying the cold archives")?;
    }

    let ledger = dir.join("ledger");
    backup::copy_ledger_allowlisted(&cfg.audit.dir, &ledger).context("copying the audit ledger")?;
    // Most of the ledger is closed and never changes. What was written to meanwhile is
    // copied again while nothing can be.
    if let Some(live) = crate::audit::global().filter(|l| l.dir() == cfg.audit.dir) {
        live.while_quiet(|from| catch_up(from, &ledger))
            .context("copying the audit ledger")?;
    }

    backup::seal(cfg, dir, "online_pinned", &found, None)?;
    flush(dir)
}

/// Copy again what has another size than its copy, or none.
fn catch_up(from: &Path, to: &Path) -> Result<()> {
    for part in ["segments", "checkpoints"] {
        let Ok(files) = std::fs::read_dir(from.join(part)) else {
            continue;
        };
        std::fs::create_dir_all(to.join(part))?;
        for file in files {
            let file = file?;
            let copy = to.join(part).join(file.file_name());
            let size = file.metadata()?.len();
            if std::fs::metadata(&copy).map(|m| m.len()).ok() != Some(size) {
                std::fs::copy(file.path(), &copy)?;
            }
        }
    }
    Ok(())
}

fn size_of(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries.flatten().map(|e| size_of(&e.path())).sum()
}

/// Is there room for `bytes` more in `dir`?
fn check_room(dir: &Path, bytes: u64, room: Room) -> Result<()> {
    let Some(space) = room(dir) else {
        return Ok(()); // it does not say, and a failed copy is cleaned up after
    };
    let spare = space.total / 100 * LEAVE_FREE_PERCENT;
    if space.free < bytes.saturating_add(spare) {
        const GIB: f64 = (1u64 << 30) as f64;
        bail!(
            "the backup takes {:.1} GiB and {} has {:.1} GiB free, of which {:.1} GiB has to \
             stay free. Keep fewer backups ([backup] keep), or keep them on another disk ([backup] dir)",
            bytes as f64 / GIB,
            dir.display(),
            space.free as f64 / GIB,
            spare as f64 / GIB,
        );
    }
    Ok(())
}

/// See to it that the image is on the disk before it gets its name.
fn flush(dir: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    let dir = std::fs::File::open(dir)?;
    // SAFETY: `dir` is an open descriptor for as long as the call takes.
    if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("writing the backup to disk");
    }
    Ok(())
}

/// A directory name for a backup begun at `at_us`. Names sort by time.
fn image_dir_name(at_us: i64) -> String {
    let t = chrono::DateTime::from_timestamp_micros(at_us).unwrap_or_default();
    format!("garmr-{}", t.format("%Y%m%dT%H%M%SZ"))
}

/// The time in a name this schedule gave, and only then.
fn taken_at(name: &str) -> Option<i64> {
    let time = name.strip_prefix("garmr-")?;
    let time = chrono::NaiveDateTime::parse_from_str(time, "%Y%m%dT%H%M%SZ").ok()?;
    Some(time.and_utc().timestamp_micros())
}

/// Remove backups that were being made when the process ended.
fn sweep_partial(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.strip_suffix(PARTIAL).and_then(taken_at).is_some() {
            tracing::info!(image = %name, "removing an unfinished backup");
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn prune(cfg: &BackupConfig) {
    let plan = garmr_core::backup_retention::plan_prune(list_images(&cfg.dir), cfg.keep);
    if let Some(note) = &plan.note {
        tracing::warn!(note = %note, "backup retention");
    }
    for id in &plan.delete {
        match std::fs::remove_dir_all(cfg.dir.join(id)) {
            Ok(()) => tracing::info!(image = %id, "deleted an old backup"),
            Err(e) => tracing::error!(image = %id, error = %e, "could not delete an old backup"),
        }
    }
}

/// The backups there are. Dated by their names, which a copy does not change, unlike the
/// time of the file. One without a manifest, or that says of itself that something was
/// wrong, does not count as one that can be restored.
fn list_images(dir: &Path) -> Vec<garmr_core::backup_retention::BackupEntry> {
    let mut images = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let id = entry.file_name().to_string_lossy().to_string();
        let Some(created_at_us) = taken_at(&id) else {
            continue; // not ours, and never to be deleted
        };
        if !entry.path().is_dir() {
            continue;
        }
        let verdict = std::fs::read(entry.path().join("backup.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice::<SignedBackup>(&raw).ok())
            .map(|signed| signed.manifest.integrity);
        images.push(garmr_core::backup_retention::BackupEntry {
            id,
            created_at_us,
            degraded: verdict.as_deref() != Some("verified"),
        });
    }
    images
}

#[cfg(test)]
mod tests {
    use garmr_audit::{AuditLedger, AuditRecord, LedgerConfig, Signer, SoftwareSigner};
    use garmr_core::backup::BackupManifest;
    use garmr_core::{Case, Detection, Event};
    use skade::arrow_array::StringArray;

    use super::*;

    fn events(numbers: std::ops::Range<i64>) -> Vec<Event> {
        let event = |n: i64| Event {
            ts: chrono::DateTime::from_timestamp(1_790_000_000 + n, 0).unwrap(),
            host: "h".into(),
            service: "s".into(),
            source: "s".into(),
            environment: "e".into(),
            severity: "info".into(),
            log_type: "t".into(),
            message: format!("event {n}"),
            fields: Default::default(),
        };
        numbers.map(event).collect()
    }

    /// The one that counts: a backup taken in the middle of events coming in and being
    /// compacted, with replaced files deleted at once, is restored and has it all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_backup_taken_while_garmr_works_can_be_restored() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        let config = at("garmr.toml");
        std::fs::write(
            &config,
            format!(
                "[store]\nwarehouse_dir = {:?}\nstate_db = {:?}\nsearch_dir = {:?}\n\
                 compact_snapshot_threshold = 8\ncompact_gc_grace_secs = 0\n\
                 [ingest]\ncollectors_file = {:?}\n[detect]\nrules_dir = {:?}\ncorrelations_dir = {:?}\n\
                 [agent]\nbackend = \"anthropic\"\nmodel = \"m\"\n\
                 [retention]\ncold_dir = {:?}\n\
                 [backup]\ndir = {:?}\nkeep = 1\ninclude_cold = true\n\
                 [audit]\nenabled = false\ndir = {:?}\n",
                at("warehouse"),
                at("state.redb"),
                at("search"),
                at("collectors.json"),
                at("rules"),
                at("correlations"),
                at("cold"),
                at("backups"),
                at("audit"),
            ),
        )
        .unwrap();
        let cfg = garmr_core::Config::load(&config).unwrap();
        std::fs::create_dir(at("cold")).unwrap();
        std::fs::write(at("cold/2026-07.parquet"), b"an archive").unwrap();
        let key = std::sync::Arc::new(
            SoftwareSigner::load_or_create(&crate::bundle::default_key_path(&cfg)).unwrap(),
        );
        let public_key = hex::encode(key.public_key());
        AuditLedger::open(&cfg.audit.dir, LedgerConfig::default(), key)
            .unwrap()
            .append(AuditRecord::new("test", "test"))
            .unwrap();

        crate::cmd::collectors_add(&at("collectors.json"), "web-1", &[], None).unwrap();
        let login = std::fs::read(at("collectors.json")).unwrap();

        let store = Store::open_writable(&cfg).await.unwrap();
        let case = Case::open(Detection {
            rule_id: "r".into(),
            rule_title: "r".into(),
            level: "high".into(),
            attack: Vec::new(),
            event: events(0..1).remove(0),
            observed_at: chrono::Utc::now(),
            realert_secs: None,
        });
        store.state.put_case(&case).unwrap();
        const BEFORE: i64 = 40;
        for n in 0..BEFORE {
            store.events.append(events(n..n + 1)).await.unwrap();
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writing = tokio::spawn({
            let (handle, stop) = (store.events.clone(), stop.clone());
            async move {
                let mut n = BEFORE;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    handle.append(events(n..n + 1)).await.unwrap();
                    n += 1;
                }
                n
            }
        });
        // Not the room there is: the test is not about how full the disk it runs on is.
        let image = capture(&cfg, &store, |_| None).await.unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let after = writing.await.unwrap();
        assert!(after > BEFORE, "events came in meanwhile");
        drop(store);

        let signed = std::fs::read(image.join("backup.json")).unwrap();
        let signed: SignedBackup = serde_json::from_slice(&signed).unwrap();
        assert_eq!(signed.manifest.integrity, "verified");
        assert_eq!(signed.manifest.mode, "online_pinned");
        assert!(!signed.manifest.warehouse.metadata_digest.is_empty());
        assert_eq!(signed.manifest.ledger.head_seq, 1);
        assert!(!at("warehouse/.backup-pin/0").exists());

        // A different garmr by now.
        for lost in [
            "warehouse",
            "state.redb",
            "cold",
            "collectors.json",
            "collectors.json.key",
        ] {
            let _ = std::fs::remove_dir_all(at(lost));
            let _ = std::fs::remove_file(at(lost));
        }
        let cli = crate::cli::Cli {
            config: Some(config),
            cmd: crate::cli::Cmd::Serve,
        };
        backup::backup_cmd(
            &cli,
            &crate::cli::BackupCmd::Restore {
                dir: image,
                key: Some(public_key),
                force: false,
                accept_degraded: false,
                skip_cold: false,
                dry_run: false,
            },
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read(at("collectors.json")).unwrap(), login);
        assert!(at("collectors.json.key").is_file());
        // The restore looked at the result, and lets go of it a moment later.
        let store = loop {
            match Store::open(&cfg).await {
                Ok(store) => break store,
                Err(e) if e.to_string().contains("already open") => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        assert_eq!(store.state.list_cases().unwrap()[0].id, case.id);
        assert_eq!(
            std::fs::read(at("cold/2026-07.parquet")).unwrap(),
            b"an archive"
        );
        // Every event up to some moment during the backup, and no gap before it.
        let rows = store
            .events
            .sql("SELECT message FROM events ORDER BY event_ts")
            .await
            .unwrap();
        let text: Vec<String> = rows
            .iter()
            .flat_map(|batch| {
                let column = batch.column(0).as_any().downcast_ref::<StringArray>();
                let column = column.expect("text").iter();
                column.map(|v| v.unwrap().to_string()).collect::<Vec<_>>()
            })
            .collect();
        let expected: Vec<String> = (0..text.len()).map(|n| format!("event {n}")).collect();
        assert_eq!(text, expected);
        assert!((BEFORE..=after).contains(&(text.len() as i64)));
    }

    #[test]
    fn names_sort_by_time_and_read_back() {
        let (a, b) = (1_700_000_000_000_000, 1_800_000_000_000_000);
        assert!(image_dir_name(a) < image_dir_name(b));
        assert_eq!(taken_at(&image_dir_name(a)), Some(a));
    }

    #[test]
    fn only_what_this_schedule_made_is_ever_removed() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        for name in [
            "garmr-20260814T101500Z",
            "garmr-20260815T101500Z",
            "garmr-20260816T101500Z",
            "garmr-20260814T101500Z.partial",
            "someone-elses-data",
            "garmr-not-a-time",
            "garmr-not-a-time.partial",
        ] {
            std::fs::create_dir(at(name)).unwrap();
        }
        // The oldest is the only one that can be restored.
        let signed = SignedBackup {
            manifest: BackupManifest {
                integrity: "verified".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        std::fs::write(
            at("garmr-20260814T101500Z/backup.json"),
            serde_json::to_vec(&signed).unwrap(),
        )
        .unwrap();

        sweep_partial(root.path());
        prune(&BackupConfig {
            dir: root.path().into(),
            keep: 1,
            ..Default::default()
        });
        let mut left: Vec<String> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "garmr-20260814T101500Z",
                "garmr-20260816T101500Z",
                "garmr-not-a-time",
                "garmr-not-a-time.partial",
                "someone-elses-data",
            ]
        );
    }

    #[test]
    fn a_backup_that_would_fill_the_disk_is_not_begun() {
        let room: Room = |_| {
            Some(Space {
                free: 15,
                total: 100,
            })
        };
        let dir = Path::new("/backups");
        check_room(dir, 10, room).unwrap();
        let e = check_room(dir, 11, room).unwrap_err().to_string();
        assert!(
            e.contains("[backup] keep") && e.contains("another disk"),
            "{e}"
        );
    }
}
