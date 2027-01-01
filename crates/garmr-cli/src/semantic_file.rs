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

#[cfg(feature = "semantic")]
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use garmr_core::Config;
#[cfg(feature = "semantic")]
use skade::arrow_array::{Array, RecordBatch, StringArray, TimestampMicrosecondArray};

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

/// Message → vector. A vector depends only on the text, so a rebuild takes the ones it
/// already has from here and embeds only the messages that are new.
#[cfg(feature = "semantic")]
pub(crate) type Vectors = HashMap<String, Vec<f32>>;

/// The vectors of `index`, to hand to [`build`].
#[cfg(feature = "semantic")]
pub(crate) fn vectors(index: &garmr_embed::VectorStore) -> Vectors {
    index
        .records()
        .map(|r| (r.message.clone(), r.vec.clone()))
        .collect()
}

/// A new index of `rows`, which are the result of [`messages_sql`], in their order.
/// It is not written to `path` until it is flushed.
///
/// Always a new one: every row is in the result again each time, so adding them to the
/// index there was would store it once per run.
///
/// `embed` gives a vector per text, or `None` for one it could not embed, which is then
/// left out. It gets [`EMBED_BATCH`] texts at a time, because one padded forward per
/// batch is much cheaper than one per message.
#[cfg(feature = "semantic")]
pub(crate) fn build(
    path: &Path,
    max: usize,
    model_digest: &str,
    rows: &[RecordBatch],
    mut vectors: Vectors,
    embed: impl Fn(&[&str]) -> Vec<Option<Vec<f32>>>,
) -> garmr_embed::VectorStore {
    let mut records = Vec::new();
    for b in rows {
        let text = |column: usize| b.column(column).as_any().downcast_ref::<StringArray>();
        let ts = b.column(0).as_any();
        let ts = ts.downcast_ref::<TimestampMicrosecondArray>();
        let (Some(ts), Some(host), Some(service), Some(source), Some(message)) =
            (ts, text(1), text(2), text(3), text(4))
        else {
            continue;
        };
        // An empty source is deliberate: `Record::allowed_by` treats it as readable by
        // no scope, so a row that cannot be attributed is withheld from a confined
        // credential rather than guessed at.
        let or_empty = |column: &StringArray, i| {
            let value = column.is_valid(i).then(|| column.value(i));
            value.unwrap_or_default().to_string()
        };
        for i in (0..b.num_rows()).filter(|&i| message.is_valid(i)) {
            records.push(garmr_embed::Record {
                ts_micros: if ts.is_valid(i) { ts.value(i) } else { 0 },
                host: or_empty(host, i),
                service: or_empty(service, i),
                source: or_empty(source, i),
                message: message.value(i).to_string(),
                vec: Vec::new(),
            });
        }
    }

    let mut seen = HashSet::new();
    let new: Vec<&str> = records
        .iter()
        .map(|r| r.message.as_str())
        .filter(|m| !vectors.contains_key(*m) && seen.insert(*m))
        .collect();
    for texts in new.chunks(EMBED_BATCH) {
        for (text, vector) in texts.iter().zip(embed(texts)) {
            if let Some(vector) = vector {
                vectors.insert(text.to_string(), vector);
            }
        }
    }

    let mut index = garmr_embed::VectorStore::new(path, max, model_digest);
    for mut record in records {
        if let Some(vector) = vectors.get(&record.message) {
            record.vec.clone_from(vector);
            index.push(record);
        }
    }
    index
}

/// How many texts go through the model at once.
#[cfg(feature = "semantic")]
const EMBED_BATCH: usize = 64;

/// Embed `texts` with the model, for [`build`]. If the batch fails, say because it does
/// not fit in memory, they go one by one, so that one bad text costs only itself.
#[cfg(feature = "semantic")]
pub(crate) fn embed(embedder: &garmr_embed::Embedder, texts: &[&str]) -> Vec<Option<Vec<f32>>> {
    match embedder.embed_batch(texts) {
        Ok(vectors) => vectors.into_iter().map(Some).collect(),
        Err(e) => {
            tracing::warn!(error = %e, n = texts.len(), "semantic: batch embed failed — per-message fallback");
            let one = |text: &&str| {
                let vector = embedder.embed(text);
                vector
                    .inspect_err(|e| tracing::warn!(error = %e, "semantic: message not embedded"))
                    .ok()
            };
            texts.iter().map(one).collect()
        }
    }
}

#[cfg(all(test, feature = "semantic"))]
mod tests {
    use super::*;
    use skade::arrow_schema::{DataType, Field, Schema, TimeUnit};
    use std::sync::Arc;

    #[test]
    fn a_text_is_embedded_once_and_a_row_without_a_vector_is_left_out() {
        let long: Vec<String> = (10..10 + 2 * EMBED_BATCH).map(|n| "x".repeat(n)).collect();
        // (host, message)
        let mut rows = vec![
            (Some("web"), Some("failed")),
            (Some("db"), Some("failed")),
            (Some("web"), Some("bad")),
            (Some("web"), None),
            (None, Some("no host")),
        ];
        rows.extend(long.iter().map(|m| (Some("web"), Some(m.as_str()))));

        let text = |name| Field::new(name, DataType::Utf8, true);
        let time = DataType::Timestamp(TimeUnit::Microsecond, None);
        let schema = Schema::new(vec![
            Field::new("ts", time, true),
            text("host"),
            text("service"),
            text("source"),
            text("message"),
        ]);
        let times: TimestampMicrosecondArray = (0..rows.len() as i64).map(Some).collect();
        let hosts: Arc<StringArray> = Arc::new(rows.iter().map(|r| r.0).collect());
        let messages: Arc<StringArray> = Arc::new(rows.iter().map(|r| r.1).collect());
        let batch = RecordBatch::try_new(
            Arc::new(schema),
            vec![
                Arc::new(times),
                hosts.clone(),
                hosts.clone(),
                hosts,
                messages,
            ],
        )
        .unwrap();

        // The model stand-in: a vector that tells the texts apart, and none for "bad".
        let embedded = std::cell::RefCell::new(Vec::new());
        let embed = |texts: &[&str]| {
            assert!(texts.len() <= EMBED_BATCH);
            embedded.borrow_mut().extend(texts.iter().map(|t| t.len()));
            let vector = |t: &&str| vec![t.len() as f32; garmr_embed::EMBED_DIM];
            let one = |t: &&str| (*t != "bad").then(|| vector(t));
            texts.iter().map(one).collect()
        };
        let index = build(
            Path::new("unused"),
            1000,
            "m",
            &[batch],
            Vectors::new(),
            embed,
        );

        let records: Vec<_> = index.records().collect();
        let first: Vec<_> = records[..3]
            .iter()
            .map(|r| (r.ts_micros, r.host.as_str(), r.message.as_str()))
            .collect();
        assert_eq!(
            first,
            [
                (0, "web", "failed"),
                (1, "db", "failed"),
                (4, "", "no host")
            ]
        );
        assert_eq!(records.len(), 3 + long.len());
        assert!(records.iter().all(|r| r.vec[0] == r.message.len() as f32));
        // "failed", "bad", "no host" and the long ones, each once.
        assert_eq!(embedded.borrow().len(), 3 + long.len());
    }
}
