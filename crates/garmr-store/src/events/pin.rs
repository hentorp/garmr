// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The table as it is at one moment, kept for a backup while the table moves on.
//!
//! The files of a table are never changed once written, only replaced and then
//! deleted. So the writer gives each of them a second name (a hard link), which takes
//! no room and hardly any time, and copies only the small catalog that says which
//! files the table consists of. After that the backup can take as long as it needs:
//! a compaction that deletes a file removes the table's name for it and not the pin's.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use garmr_core::{Error, Result};

use super::merge;

/// Inside the warehouse, because a hard link cannot cross file systems, nor the mounts
/// a service manager may put around a directory.
const DIR: &str = ".backup-pin";
const CATALOG: &str = "catalog.redb";

/// A moment of the warehouse, laid out like the warehouse itself. Let go of when
/// dropped.
#[derive(Debug)]
pub struct Pin {
    dir: PathBuf,
    /// The snapshot of the events table that was current.
    pub snapshot_id: Option<i64>,
    /// What a copy of it takes.
    pub bytes: u64,
}

impl Pin {
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Remove what a backup left when the process last ended.
pub fn sweep(warehouse: &Path) {
    let _ = std::fs::remove_dir_all(warehouse.join(DIR));
}

/// Pin the warehouse. To be called by the writer, between two commits: the catalog is
/// a database that is being written to otherwise.
pub(super) async fn take(events: &skade::Table, warehouse: &Path) -> Result<Pin> {
    static NUMBER: AtomicU64 = AtomicU64::new(0);
    let needed = merge::current_files(events).await?;
    let mut pin = Pin {
        dir: warehouse
            .join(DIR)
            .join(NUMBER.fetch_add(1, Ordering::Relaxed).to_string()),
        snapshot_id: events.current_snapshot_id(),
        bytes: 0,
    };
    let data = merge::data_dir(events);
    let warehouse = warehouse.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let root = warehouse.canonicalize().map_err(Error::store)?;
        let real = |path: PathBuf| path.canonicalize().unwrap_or(path);
        let mut missing: HashSet<PathBuf> = needed.into_iter().map(real).collect();
        let data = data.map(real);
        pin.bytes = link(&root, &root, &pin.dir, data.as_deref(), &mut missing)
            .map_err(|e| Error::store(format!("pinning the events for a backup: {e}")))?;
        match missing.iter().next() {
            None => Ok(pin),
            Some(file) => Err(Error::store(format!(
                "the events table refers to {} file(s) that are not in the warehouse, such as {}",
                missing.len(),
                file.display()
            ))),
        }
    })
    .await
    .map_err(Error::store)?
}

/// Link everything below `dir` into `to`, and tick it off in `missing`. Of the data
/// files of the events table only those still in `missing` are taken: the others are on
/// their way in or out.
fn link(
    root: &Path,
    dir: &Path,
    to: &Path,
    data: Option<&Path>,
    missing: &mut HashSet<PathBuf>,
) -> std::io::Result<u64> {
    std::fs::create_dir_all(to)?;
    let mut bytes = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let (from, kind) = (entry.path(), entry.file_type()?);
        let to = to.join(entry.file_name());
        if from == root.join(DIR) {
            continue;
        }
        if kind.is_dir() {
            bytes += link(root, &from, &to, data, missing)?;
        } else if kind.is_file() {
            let wanted = missing.remove(&from);
            if !wanted && data == Some(dir) {
                continue;
            }
            let copied = if from == root.join(CATALOG) {
                std::fs::copy(&from, &to).map(Some)
            } else {
                std::fs::hard_link(&from, &to).map(|()| None)
            };
            match copied {
                Ok(Some(n)) => bytes += n,
                Ok(None) => bytes += entry.metadata()?.len(),
                // Tidied away since the directory was read.
                Err(e) if !wanted && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(bytes)
}
