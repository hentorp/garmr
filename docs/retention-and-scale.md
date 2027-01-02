# Retention & scale — hot/cold tiering

garmr's event store is a single embedded skade (Iceberg) lakehouse with one
writer. Every commit adds one small file, so the table is **compacted** as it
grows: after `compact_snapshot_threshold` commits the small files are merged into
larger ones, and rows that are archived, expired or erased are dropped on the way.

- Only files that need it are rewritten. What compaction costs follows what has
  come in since the last one, not how much is stored, and it needs free disk for
  the files it is merging, not for a second copy of the table.
- It runs beside ingest. Appends wait for its commits, never for a rewrite.
- The writer also deletes the table metadata of superseded commits. Each commit
  writes a new, longer copy of it, so without this it outgrows the events: 2,000
  one-event commits leave 1.5 GB of metadata, and 23 MB with it
  (`cargo test --release -p garmr-store growth -- --ignored --nocapture`).

**Hot/cold tiering** (the Splunk hot→frozen→thawed model) keeps the disk and the
queries bounded: only a recent window stays in the hot table, and older windows are
sealed into an immutable cold tier.

`garmr compact` is the offline alternative: it rebuilds the whole table in one go,
with the daemon stopped. That does need as much free disk as the table takes. It is
for a store that was left without automatic compaction.

## How it works

1. **Seal** (`[retention]`, runs every `interval_secs`). Each pass finds
   `window_days`-sized `event_ts` windows older than `now - retention_days` and
   seals each into a checksummed cold archive (znippy by default) under
   `cold_dir`. Sealing does not yet remove the rows from hot.
2. **Prune.** The next compaction drops rows already sealed to cold (`archived`
   in the compaction log) — reclaiming hot space. So
   the hot table converges to `~retention_days` of data. A row counts as sealed
   only if its window is sealed *and* that window's archive was not told to leave
   the row's source out (see [Per-class retention](#per-class-retention)).
3. **Query.** Recent data is served hot by `/api/query` (fast). Sealed history is
   thawed on demand:
   - HTTP: `GET /api/query/cold?sql=<SELECT…>&from=<rfc3339>&to=<rfc3339>` —
     runs read-only SQL over the archives overlapping the range; the response
     includes `archives` (how many were thawed). Bound the range; an unbounded
     cold query over years of archives is refused.
   - CLI (offline, daemon stopped): `garmr cold-query "<SELECT…>" --from … --to …`.

   Two cold queries run at a time and further ones wait. Thawed copies, and archives
   fetched from S3, go to a scratch directory under `cold_dir` and are deleted when the
   query ends. A query that would leave less than 1 GiB free on that disk is refused
   before it starts: narrow the range, or free some space. What a crash leaves in the
   scratch directory is removed after a day.

## Configuration

```toml
retention_days = 14           # hot window

[retention]
cold_dir = "/var/lib/garmr/cold"
window_days = 1               # seal granularity
interval_secs = 1800          # how often the seal pass runs
```

- **Lower `retention_days`** → smaller hot table → less disk and faster queries over
  long ranges, at the cost of more queries hitting the (slower) cold path. Raise it
  to keep more history hot.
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
  duplicates of the archive. They take hot disk space for as long as the manifest
  entry has no record. This is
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
  a shorter `retention_days` is the lever if the disk fills up.
- The shippers retry on push failure, so a pause in the writer delays logs but never
  drops them.

## Moving the events to another disk

The events table holds the absolute path of its files, so they have to be found at the
same path afterwards. Stop `garmr serve`, copy the data directory to the new disk, and
mount that disk where the directory was. `garmr.toml` stays as it is.

A link works as well:

```
mv /var/lib/garmr/data/warehouse /mnt/large/warehouse
ln -s /mnt/large/warehouse /var/lib/garmr/data/warehouse
```

Under systemd, add `/mnt/large/warehouse` to `ReadWritePaths=` then. A later `garmr backup
restore` puts the events where the link is, and so on the old disk again.

If nothing is at the old path, `serve` does not start.
