// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Whether the events table is in this node's own warehouse.
//!
//! Iceberg writes the place of a table into the table, as an absolute path. So a copy of
//! a warehouse, such as a backup restored into another directory, is a second catalog of
//! the files it was copied from. It can be read for as long as those are there. But they
//! belong to another node: to delete what this catalog does not know of would delete
//! what that node has stored since, and it would do the same to what was written here.

use std::path::Path;

use garmr_core::{Error, Result};

use super::merge::local;

/// Are these the same directory? Not decided by name: a warehouse that was moved, with a
/// link left behind, has two, and so has one behind a bind mount.
pub(super) fn same(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let id = |path: &Path| std::fs::metadata(path).map(|m| (m.dev(), m.ino()));
        matches!((id(a), id(b)), (Ok(a), Ok(b)) if a == b)
    }
    #[cfg(not(unix))]
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Fails if the files of `events` are not in the warehouse at `root`. Nothing may be
/// written or deleted then.
pub(super) fn check(events: &skade::Table, root: &Path) -> Result<()> {
    let location = events.inner().metadata().location();
    let own = local(location).is_some_and(|dir| dir.ancestors().any(|dir| same(dir, root)));
    if own {
        return Ok(());
    }
    Err(Error::store(format!(
        "the events are in {location}, which is not in the warehouse of this node ({}). It can \
         only be read from here. If this is a copy of another store, run `garmr compact` to give \
         it files of its own. If not, `warehouse_dir` is not where the events are",
        root.display()
    )))
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    use garmr_core::Config;

    use super::super::tests::{count_via, event, settle, test_cfg, tmp};
    use super::super::{compact_now, COMPACT_THRESHOLD_FLOOR};
    use crate::Store;

    /// Open a store that was just let go of: its writer gives up the locks a moment later.
    async fn reopen(cfg: &Config) -> Store {
        for _ in 0..100 {
            if let Ok(store) = Store::open_writable(cfg).await {
                return store;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Store::open_writable(cfg).await.expect("the store reopens")
    }

    async fn append(store: &Store, message: &str) {
        store.events.append(vec![event(message)]).await.unwrap();
    }

    /// Every file of the events table, its metadata included.
    fn files(dir: &Path, found: &mut BTreeSet<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            match entry.path() {
                path if path.is_dir() => files(&path, found),
                path => _ = found.insert(path),
            }
        }
    }

    fn table(cfg: &Config) -> BTreeSet<PathBuf> {
        let mut found = BTreeSet::new();
        files(&cfg.store.warehouse_dir.join("warehouse"), &mut found);
        found
    }

    /// A backup restored beside the node it was taken from, and the like.
    #[tokio::test]
    async fn a_copy_leaves_the_files_of_the_original_alone() {
        let base = tmp("copy");
        std::fs::create_dir_all(base.join("original")).unwrap();
        let original = test_cfg(&base.join("original"), 8);
        let copy = test_cfg(&base.join("copy"), 8);

        let store = Store::open_writable(&original).await.unwrap();
        append(&store, "one").await;
        drop(store);
        drop(reopen(&original).await);
        let copied = Command::new("cp")
            .arg("-r")
            .args([base.join("original"), base.join("copy")])
            .status();
        assert!(copied.unwrap().success());
        let store = reopen(&original).await;
        append(&store, "two").await;
        let before = table(&original);

        // It can be read, but takes nothing in.
        let reader = Store::open(&copy).await.unwrap();
        assert_eq!(count_via(&reader.events).await, 1);
        assert_eq!(table(&original), before);
        let refused = reader.events.append(vec![event("lost")]).await;
        assert!(refused.unwrap_err().to_string().contains("garmr compact"));
        drop(reader);
        let refused = loop {
            match Store::open_writable(&copy).await.err().unwrap().to_string() {
                e if e.contains("garmr compact") => break e,
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        assert!(refused.contains("original/wh/warehouse"), "{refused}");
        assert_eq!(table(&original), before);

        // With files of its own it is a store like any other.
        while compact_now(&copy).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let own = reopen(&copy).await;
        for n in 0..COMPACT_THRESHOLD_FLOOR {
            append(&own, &format!("in the copy {n}")).await;
        }
        settle(&own.events).await;
        drop(own);
        assert_eq!(table(&original), before);
        assert_eq!(count_via(&store.events).await, 2);
        drop(store);
        assert_eq!(count_via(&reopen(&original).await.events).await, 2);
        let in_copy = count_via(&reopen(&copy).await.events).await;
        assert_eq!(in_copy, 1 + COMPACT_THRESHOLD_FLOOR as i64);
        std::fs::remove_dir_all(&base).ok();
    }

    /// Moved to a larger disk, with a link where it was.
    #[tokio::test]
    async fn a_warehouse_that_was_moved_keeps_its_events() {
        let base = tmp("moved");
        std::fs::create_dir_all(&base).unwrap();
        let old = test_cfg(&base, 8);
        let mut new = old.clone();
        new.store.warehouse_dir = base.join("larger");

        let store = Store::open_writable(&old).await.unwrap();
        append(&store, "one").await;
        drop(store);
        drop(reopen(&old).await);
        std::fs::rename(&old.store.warehouse_dir, &new.store.warehouse_dir).unwrap();
        std::os::unix::fs::symlink(&new.store.warehouse_dir, &old.store.warehouse_dir).unwrap();

        // By either name. It is compacted as before, and the files go.
        let mut stored = 1;
        for cfg in [&old, &new] {
            let store = reopen(cfg).await;
            assert_eq!(count_via(&store.events).await, stored);
            for n in 0..COMPACT_THRESHOLD_FLOOR {
                append(&store, &format!("{stored} {n}")).await;
                stored += 1;
            }
            settle(&store.events).await;
            assert_eq!(count_via(&store.events).await, stored);
        }
        drop(reopen(&old).await);
        let mut data = table(&old);
        data.retain(|file| file.extension().is_some_and(|e| e == "parquet"));
        assert!(data.len() < COMPACT_THRESHOLD_FLOOR, "{data:?}");
        std::fs::remove_dir_all(&base).ok();
    }
}
