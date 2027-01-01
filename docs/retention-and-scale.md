# Retention & scale — hot/cold tiering

garmr's event store is a single embedded skade (Iceberg) lakehouse with one
writer. Ingest appends; periodically the writer **compacts** — it rebuilds the
table into a few large files so scans stay fast and old snapshots are reclaimed.

Compaction is the scaling pressure point: it runs on the writer, so while it
rebuilds, appends wait. If compaction rebuilt the *entire* history every cycle,
its cost — and the ingest stall — would grow without bound as the table grows.

The fix is **hot/cold tiering** (the Splunk hot→frozen→thawed model): keep only a
bounded recent window in the hot table, and seal older windows into an immutable
cold tier. Compaction then only ever rebuilds the bounded hot window, so its cost
is fixed by `retention_days`, **not** by total history. That is what makes ingest
scale.

## How it works

1. **Seal** (`[retention]`, runs every `interval_secs`). Each pass finds
   `window_days`-sized `event_ts` windows older than `now - retention_days` and
   seals each into a checksummed cold archive (znippy by default) under
   `cold_dir`. Sealing does not yet remove the rows from hot.
2. **Prune.** The next compaction drops rows already sealed to cold as part of
   its rebuild (`rows_pruned` in the compaction log) — reclaiming hot space. So
   the hot table converges to `~retention_days` of data. A row counts as sealed
   only if its window is sealed *and* that window's archive was not told to leave
   the row's source out (see [Per-class retention](#per-class-retention)).
3. **Query.** Recent data is served hot by `/api/query` (fast). Sealed history is
   thawed on demand:
   - HTTP: `GET /api/query/cold?sql=<SELECT…>&from=<rfc3339>&to=<rfc3339>` —
     runs read-only SQL over the archives overlapping the range; the response
     includes `archives` (how many were thawed). Bound the range; an unbounded
     cold query over years of archives is refused.
   - CLI (offline, daemon stopped): `garmr coldquery "<SELECT…>" --from … --to …`.

## Configuration

```toml
retention_days = 14           # hot window; also the compaction-cost bound

[retention]
cold_dir = "/var/lib/garmr/cold"
window_days = 1               # seal granularity
interval_secs = 1800          # how often the seal pass runs
```

- **Lower `retention_days`** → smaller hot table → cheaper, faster compaction →
  more ingest headroom, at the cost of more queries hitting the (slower) cold
  path. Raise it to keep more history hot.
- Cold archives are immutable and checksum-verified on read; a tampered or
  truncated archive is refused, not silently returned.
- Documented edge: a row arriving *more* than `retention_days` late, into a
  window already sealed, is pruned without being in that archive — re-import
  such history explicitly if needed. Real log streams are near-ordered, so this
  is rare.

## Changing `window_days`

`window_days` can be changed in either direction. It takes effect after a restart
and only for data that is not sealed yet:

- Archives that already exist keep their size, their id and their bytes, locally
  and in S3.
- Windows are aligned to multiples of `window_days`, so the next one can reach
  back over days that are already sealed. It is cut off where sealing left off,
  which makes the first window after a change shorter than the setting says. The
  log names it (`window_days changed`).
- After an increase, the next seal waits until a whole window of the new size has
  aged out, so rows can stay hot for up to `window_days` longer.
- A row that is still hot from before that point is not sealed again. If its
  archive holds it, the next compaction prunes it. If no archive window covers it
  (it arrived late, for a day that had no data), it stays hot.

Versions before this could overwrite an archive when `window_days` was raised,
or seal the same rows into two overlapping archives. Upgrading does not repair
either. What an overwritten archive held survives only in a backup that included
the cold tier, or in an older object version if the bucket keeps them. Overlapping
archives stay readable, but a cold query over both returns the rows they share
twice.

A pass that stops between recording an archive and moving on (a crash, or a
failed upload) is finished by the next one: it verifies the archive, completes the
upload and continues. It seals the window again only if no copy of the archive is
intact and its rows are still hot. If they are not, it logs an error, leaves the
archive as it is and continues.

## Per-class retention

A source listed under `[[retention.class]]` is left out of cold archives, and its
rows are pruned from hot once older than `hot_days`. The hot copy is therefore
the only copy, except in archives sealed before the class was added.

Each archive's manifest entry records which sources were left out when it was
sealed (`excluded_sources`). Pruning goes by that record, not by today's config,
so editing the config never changes what an existing archive is assumed to hold:

- **Removing (or renaming) a class.** Its rows in windows that are already sealed
  stay hot. No archive holds them, and the class that would have expired them is
  gone, so they stay until you list the source again. Windows sealed from then on
  include the source as normal. This also covers rows that were kept for a legal
  hold: clearing the hold does not delete them either.
- **Adding a class.** Rows of that source in windows sealed earlier are in those
  archives. The hot copies follow the class and are pruned after `hot_days`.

A class does not delay an erasure: rows matching a `garmr erase` tombstone are
removed at the next compaction, unless their window is under legal hold (see
[Defensible deletion](enterprise/defensible-deletion.md#targeted-erasure)).

**Archives sealed before `excluded_sources` existed.** For these, garmr cannot
tell which sources are missing, so compaction prunes nothing from their windows
on the grounds of being sealed. Class expiry and erasure still apply. The cost:

- If the window had already been pruned (`pruned=true` in `garmr retention
  list`), close to nothing: the archived rows have already left the hot table.
- If it had not (`pruned=false`), its archived rows stay in the hot table as
  duplicates of the archive. They take hot disk space and make each compaction
  rebuild larger, for as long as the manifest entry has no record. This is
  normally only the windows sealed since the last compaction before the upgrade,
  but it is the whole backlog if retention had just been turned on. Compacting
  once with `serve` on the old version before upgrading avoids it, as long as no
  class has been removed from the config.

Compaction logs how many windows are in the second state (`unrecorded_windows`).
Rows that arrive late into any window without a record are kept as well, rather
than pruned as described under [Configuration](#configuration).

## Operating notes

- Sealing materialises one window at a time in RAM; keep `window_days` at 1 for
  high-volume sources so a window stays small.
- High-volume telemetry (e.g. Kunai endpoint events) dominates hot-table size;
  a shorter `retention_days` is the lever if compaction starts to stall ingest
  (watch for push timeouts / a rising compaction duration in the logs).
- The shippers retry on push failure, so a transient compaction stall delays but
  never drops logs — tiering removes the *cause* of the stall growing over time.
