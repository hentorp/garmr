// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! How the environment learner and detector page over the events table.
//!
//! Both read oldest first from a durable position of their own, one bounded page
//! per pass. They page on `event_ts`, which the SENDER sets, so neither its value
//! nor how many events share it can be trusted to be reasonable:
//!
//! **Dated ahead of the clock** (a fast clock by minutes, a broken or hostile
//! sender by years). Following such an event would park the position in the future,
//! where no live event passes it again.
//!
//! - A pass reads nothing dated after `now`. A future-dated event is HELD BACK, and
//!   consumed once, like any other, when the clock reaches it. Clamping the position
//!   alone would not do: the row would be re-read on every pass, inflating the
//!   sighting counters and repeating its findings.
//! - A stored position that is ahead of the clock counts as no position: it is
//!   reseeded the way a first run is.
//! - Held-back events are counted and logged ([`report_held_back`]).
//!
//! **Sharing one timestamp**, in any number (second-resolution senders do this in
//! every burst). The position is therefore a place in the total order
//! `(event_ts, ingest_time, event_id)`, and a page may end anywhere inside a
//! timestamp.
//!
//! - `ingest_time` is stamped by this server as a batch is stored, so an event that
//!   joins a timestamp already being read sorts after the position. `event_id` is a
//!   content hash and could land on either side of it; it only orders events within
//!   one batch. The order is over column values, so compaction cannot change it.
//! - The same event stored twice (a sender resending to a restarted server, whose
//!   ingest dedup starts empty) is examined once.
//! - If the server clock is set back, a row can still be stored behind the position.
//!   The position remembers how many rows it has passed, so this is noticed, and the
//!   whole timestamp is read again: its events may then be counted twice, but none is
//!   lost.
//! - Rows from before events had ids cannot be told apart, so they share one place in
//!   the order. A page that ends among them leaves the rest of them behind, with a
//!   warning.
//!
//! An event older than the position's timestamp is not examined: the loops follow
//! live traffic, and a late event is history to them.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use garmr_core::{Error, Event, Result};
use garmr_store::state::{EnvLoop, EnvPosition, EnvTie};
use garmr_store::Store;
use skade::arrow_array::{Array, Int64Array, RecordBatch, StringArray, TimestampMicrosecondArray};

/// The most events one pass reads. Bounds its memory whatever a sender does; what
/// is left is read by the next pass.
const PAGE: usize = 5_000;

/// One page of events for an environment loop, to be committed as a whole.
pub(super) struct EnvPage {
    /// Each event with its AUTHENTICATED collector id, oldest first.
    pub rows: Vec<(Event, Option<String>)>,
    /// Where the loop stood.
    pub from: EnvPosition,
    /// Where it stands once `rows` are dealt with.
    pub to: EnvPosition,
}

/// The next page for `which`, or `None` when there is nothing to do this pass.
/// Failures are logged here; the position has not moved, so the next pass retries.
pub(super) async fn next_page(
    store: &Store,
    which: EnvLoop,
    now: DateTime<Utc>,
) -> Option<EnvPage> {
    let now_us = now.timestamp_micros();
    let result = match position(store, which, now_us).await {
        Ok(Some(from)) => read_page(store, which, from, now_us).await,
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    result.unwrap_or_else(|e| {
        tracing::warn!(env_loop = which.name(), error = %e, "env scan failed; retrying next pass");
        None
    })
}

/// Where this pass reads from, or `None` when there is nothing to read yet. On the
/// very first run (no position) this seeds to the newest event and skips history,
/// and so does a stored position ahead of the clock: resuming from live traffic
/// forward never re-counts history or storms on a backlog.
async fn position(store: &Store, which: EnvLoop, now_us: i64) -> Result<Option<EnvPosition>> {
    let env_loop = which.name();
    let stored = store.state.env_position(which)?;
    if stored.as_ref().is_some_and(|p| p.event_ts_us <= now_us) {
        return Ok(stored);
    }
    let batches = store
        .events
        .sql(format!(
            "SELECT max(event_ts) AS m FROM events WHERE event_ts <= {}",
            ts(now_us)
        ))
        .await?;
    let newest = batches.iter().filter(|b| b.num_rows() > 0).find_map(|b| {
        let col = b.column(0).as_any();
        let col = col.downcast_ref::<TimestampMicrosecondArray>()?;
        col.is_valid(0).then(|| col.value(0))
    });
    let Some(newest) = newest else {
        match stored {
            None => tracing::debug!(env_loop, "env scan: no events yet"),
            // Every stored event is ahead of the clock too, so it is as likely the
            // clock that is wrong (a host that booted with it reset). Rewinding to
            // it would replay the whole history once the time is corrected.
            Some(p) => tracing::warn!(
                env_loop,
                watermark_us = p.event_ts_us,
                now_us,
                "env scan: watermark is ahead of the clock and there is no event to \
                 reseed from; waiting"
            ),
        }
        return Ok(None);
    };
    store
        .state
        .move_env_position(which, stored.as_ref(), &EnvPosition::past(newest))?;
    match stored {
        None => tracing::info!(
            env_loop,
            watermark_us = newest,
            "env scan: seeded watermark, skipping history"
        ),
        Some(p) => tracing::warn!(
            env_loop,
            from_us = p.event_ts_us,
            to_us = newest,
            "env scan: watermark was ahead of the clock, so no new event could pass it; \
             reseeded to the newest event. Events that arrived while it was stuck were \
             not examined by this loop"
        ),
    }
    Ok(None)
}

async fn read_page(
    store: &Store,
    which: EnvLoop,
    stored: EnvPosition,
    now_us: i64,
) -> Result<Option<EnvPage>> {
    let mut start = stored.clone();
    // Rows with the start's own timestamp that it is already past.
    let mut passed = 0;
    if let Some(tie) = &stored.tie {
        let behind = count_behind(store, stored.event_ts_us, tie).await?;
        if behind.before > tie.before {
            tracing::warn!(
                env_loop = which.name(),
                event_ts_us = stored.event_ts_us,
                missed = behind.before - tie.before,
                "env scan: events were stored behind the position, which means the server \
                 clock was set back; reading their timestamp again, so some of its events \
                 may be counted twice"
            );
            start = EnvPosition::past(stored.event_ts_us - 1);
        } else {
            passed = behind.through;
        }
    }

    let batches = store
        .events
        .sql(format!(
            "SELECT event_ts, host, source, log_type, fields, collector_id, ingest_time, event_id \
             FROM events WHERE {} AND event_ts <= {} \
             ORDER BY event_ts, ingest_time NULLS FIRST, event_id NULLS FIRST LIMIT {PAGE}",
            after(&start),
            ts(now_us)
        ))
        .await?;
    let keys = keys(&batches)?;
    let Some(last) = keys.last() else {
        return Ok(None);
    };
    if keys.len() == PAGE && last.event_id.is_empty() {
        // Only rows from before events had ids, and only if they were dated ahead of
        // the clock back then: nothing tells the rest of them from this one.
        tracing::warn!(
            env_loop = which.name(),
            event_ts_us = last.event_ts_us,
            "env scan: a page ended among events without an id; any more with this \
             timestamp are not examined"
        );
    }
    let before = keys
        .iter()
        .filter(|k| k.event_ts_us == last.event_ts_us && *k != last)
        .count() as u64;
    let to = EnvPosition {
        event_ts_us: last.event_ts_us,
        tie: Some(EnvTie {
            ingest_time_us: last.ingest_time_us,
            event_id: last.event_id.to_string(),
            before: if last.event_ts_us == start.event_ts_us {
                passed + before
            } else {
                before
            },
        }),
    };

    let resent = resent(store, &start, &keys).await?;
    let mut examined = HashSet::new();
    let mut rows = Vec::with_capacity(keys.len());
    let all_rows = batches
        .iter()
        .flat_map(|b| (0..b.num_rows()).map(move |row| (b, row)));
    for (key, (batch, row)) in keys.iter().zip(all_rows) {
        let copy = (key.event_ts_us == start.event_ts_us && resent.contains(key.event_id))
            || !examined.insert((key.event_ts_us, key.event_id));
        if copy && !key.event_id.is_empty() {
            continue;
        }
        rows.push(event_at(batch, row, key.event_ts_us));
    }
    Ok(Some(EnvPage {
        rows,
        from: stored,
        to,
    }))
}

/// A row's place in the scan order. Rows from before events had ids have neither an
/// ingest time nor an id, and sort first.
#[derive(PartialEq)]
struct Key<'a> {
    event_ts_us: i64,
    ingest_time_us: i64,
    event_id: &'a str,
}

fn keys(batches: &[RecordBatch]) -> Result<Vec<Key<'_>>> {
    fn column<'a, T: 'static>(b: &'a RecordBatch, name: &str) -> Result<&'a T> {
        b.column_by_name(name)
            .and_then(|c| c.as_any().downcast_ref::<T>())
            .ok_or_else(|| Error::store(format!("events.{name} is missing or has another type")))
    }
    let mut out = Vec::new();
    for b in batches {
        let event_ts = column::<TimestampMicrosecondArray>(b, "event_ts")?;
        let ingest_time = column::<TimestampMicrosecondArray>(b, "ingest_time")?;
        let event_id = column::<StringArray>(b, "event_id")?;
        for row in 0..b.num_rows() {
            out.push(Key {
                event_ts_us: event_ts.value(row),
                ingest_time_us: if ingest_time.is_valid(row) {
                    ingest_time.value(row)
                } else {
                    0
                },
                event_id: if event_id.is_valid(row) {
                    event_id.value(row)
                } else {
                    ""
                },
            });
        }
    }
    Ok(out)
}

fn event_at(b: &RecordBatch, row: usize, event_ts_us: i64) -> (Event, Option<String>) {
    use skade::arrow_cast::display::array_value_to_string;
    let text = |column: usize| array_value_to_string(b.column(column), row).unwrap_or_default();
    let event = Event {
        ts: DateTime::from_timestamp_micros(event_ts_us).unwrap_or_default(),
        host: text(1).into(),
        service: "".into(),
        source: text(2).into(),
        environment: "".into(),
        severity: "".into(),
        log_type: text(3).into(),
        message: String::new(),
        fields: serde_json::from_str(&text(4)).unwrap_or_default(),
    };
    let collector_id = (!b.column(5).is_null(row))
        .then(|| text(5))
        .filter(|id| !id.is_empty());
    (event, collector_id)
}

struct Behind {
    /// Rows sorting before the tie.
    before: u64,
    /// Those, and the tie itself.
    through: u64,
}

/// Count the rows sharing `event_ts_us` that a position at `tie` is past.
async fn count_behind(store: &Store, event_ts_us: i64, tie: &EnvTie) -> Result<Behind> {
    let batches = store
        .events
        .sql(format!(
            "SELECT count(*) FILTER (WHERE {}) AS before, count(*) AS through \
             FROM events WHERE event_ts = {} AND {}",
            up_to(tie, "<"),
            ts(event_ts_us),
            up_to(tie, "<=")
        ))
        .await?;
    let count = |column: usize| -> u64 {
        batches
            .iter()
            .filter(|b| b.num_rows() > 0)
            .filter_map(|b| b.column(column).as_any().downcast_ref::<Int64Array>())
            .map(|c| c.value(0) as u64)
            .sum()
    };
    Ok(Behind {
        before: count(0),
        through: count(1),
    })
}

/// Which of the page's events are copies of one that `start` is already past. Only
/// events sharing its timestamp can be: the id covers the timestamp.
async fn resent(store: &Store, start: &EnvPosition, page: &[Key<'_>]) -> Result<HashSet<String>> {
    let Some(tie) = &start.tie else {
        return Ok(HashSet::new());
    };
    let ids: Vec<String> = page
        .iter()
        .take_while(|k| k.event_ts_us == start.event_ts_us)
        .filter(|k| !k.event_id.is_empty())
        .map(|k| text(k.event_id))
        .collect();
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    // `substr(event_id, 1)` is the id itself. On the bare column the list would be
    // pushed down into the table scan, which compares every row with every id in
    // turn: seconds per pass, growing with the burst. As a filter it is a hash lookup.
    let batches = store
        .events
        .sql(format!(
            "SELECT DISTINCT event_id FROM events \
             WHERE event_ts = {} AND {} AND substr(event_id, 1) IN ({})",
            ts(start.event_ts_us),
            up_to(tie, "<="),
            ids.join(",")
        ))
        .await?;
    Ok(batches
        .iter()
        .filter_map(|b| b.column(0).as_any().downcast_ref::<StringArray>())
        .flat_map(|c| c.iter().flatten().map(str::to_string))
        .collect())
}

/// SQL: the rows a position has yet to read.
fn after(p: &EnvPosition) -> String {
    let at = ts(p.event_ts_us);
    match &p.tie {
        None => format!("event_ts > {at}"),
        Some(tie) => {
            let (ingest, id) = (ts(tie.ingest_time_us), text(&tie.event_id));
            format!(
                "event_ts >= {at} AND (event_ts > {at} OR ingest_time > {ingest} \
                 OR (ingest_time = {ingest} AND event_id > {id}))"
            )
        }
    }
}

/// SQL: among rows sharing the tie's timestamp, those sorting before it (`<`), or
/// also the tie itself (`<=`).
fn up_to(tie: &EnvTie, op: &str) -> String {
    if tie.event_id.is_empty() {
        // Rows without an id sort first and all share one place: a position there is
        // past every one of them, and none of them is before it.
        let rows = if op == "<" {
            "false"
        } else {
            "ingest_time IS NULL"
        };
        return rows.into();
    }
    let (ingest, id) = (ts(tie.ingest_time_us), text(&tie.event_id));
    format!(
        "(ingest_time IS NULL OR ingest_time < {ingest} \
         OR (ingest_time = {ingest} AND event_id {op} {id}))"
    )
}

fn ts(us: i64) -> String {
    format!("to_timestamp_micros({us})")
}

fn text(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Surface the events an environment loop is holding back because they are dated
/// ahead of `now_us`: always as a gauge, and as a warning when there are more than
/// `peak`, the most already warned about. So a standing backlog logs once, not on
/// every pass.
pub(super) async fn report_held_back(store: &Store, which: EnvLoop, now_us: i64, peak: &mut i64) {
    let env_loop = which.name();
    let sql = format!(
        "SELECT count(*) AS n FROM events WHERE event_ts > {}",
        ts(now_us)
    );
    let batches = match store.events.sql(sql).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(env_loop, error = %e, "env scan: held-back count failed");
            return;
        }
    };
    let held: i64 = batches
        .iter()
        .filter(|b| b.num_rows() > 0)
        .filter_map(|b| b.column(0).as_any().downcast_ref::<Int64Array>())
        .filter(|c| c.is_valid(0))
        .map(|c| c.value(0))
        .sum();
    garmr_core::metrics::registry()
        .env_held_back_events
        .set(&[("loop", env_loop)], held as f64);
    if held > *peak {
        tracing::warn!(
            env_loop,
            held,
            "events dated in the future are held back from this environment loop until \
             the clock reaches them; check the sender's clock"
        );
        *peak = held;
    } else if held == 0 {
        *peak = 0;
    }
}
