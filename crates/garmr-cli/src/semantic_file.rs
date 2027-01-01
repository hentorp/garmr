// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The semantic index as a file: where it is, which events may go into it, and how
//! an erasure deletes it.
//!
//! A record in it has a host and the full message, but no `src_ip` or `user`, so it
//! cannot be matched against an erasure, and matching on the message text would hit
//! other subjects. The file is therefore kept clean from the outside:
//!
//! - building it leaves out every event an erasure in force matches
//!   ([`messages_sql`]), and
//! - whatever makes more events match, a new erasure or a released legal hold,
//!   deletes it ([`delete`]).
//!
//! Both of the latter need the state store, which only one process can have open. A
//! running `serve` therefore never holds an index from before one of them.
//!
//! Deleting loses nothing: the file is derived from the events table and rebuilt
//! from it. It works in every build, because one without the `semantic` feature can
//! find a file that another build left behind.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use garmr_core::Config;

/// Where the semantic index is: next to the warehouse, or `GARMR_SEMANTIC_STORE`.
pub(crate) fn path(cfg: &Config) -> PathBuf {
    std::env::var_os("GARMR_SEMANTIC_STORE")
        .map(Into::into)
        .unwrap_or_else(|| {
            cfg.store
                .warehouse_dir
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("semantic-vectors.bin")
        })
}

/// Delete the index at `path`, durably. Returns whether there was one.
pub(crate) fn delete(path: &Path) -> Result<bool> {
    // An interrupted write leaves the same records in a `.tmp` beside the file.
    let mut deleted = false;
    for file in [path.to_path_buf(), path.with_extension("tmp")] {
        match std::fs::remove_file(&file) {
            Ok(()) => deleted = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("deleting the semantic index {}", file.display()))
            }
        }
    }
    if deleted {
        // Without this a power loss can bring the file back.
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("syncing {} after a deletion", dir.display()))?;
    }
    Ok(deleted)
}

/// The newest `max` distinct messages of the last `hours` hours, newest first:
/// what the index is built from. `filter` is appended to the `WHERE` clause.
///
/// - Synthetic detection events are left out, and so is what `erasures` erase. A
///   late row of an erased subject stays in the events table until the next
///   compaction, and must not get in here meanwhile.
/// - `source` is in the group key because a record carries it for data-scope
///   filtering. Without it, the same line from two sources would become one record
///   attributed to whichever won.
/// - Without the `ORDER BY`, which messages survive the cap would depend on the
///   scan order.
#[cfg(feature = "semantic")]
pub(crate) fn messages_sql(
    hours: u64,
    max: usize,
    filter: &str,
    erasures: &garmr_store::Erasures,
) -> String {
    format!(
        "SELECT max(event_ts) AS ts, host, service, source, message FROM events \
         WHERE event_ts >= now() - INTERVAL '{hours} hours' \
           AND log_type NOT IN ('anomaly', 'risk', 'baseline'){filter}{} \
         GROUP BY host, service, source, message ORDER BY ts DESC LIMIT {max}",
        erasures.sql_filter()
    )
}
