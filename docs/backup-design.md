# Backup, restore & HA promotion (Phase 13)

garmr is single-writer by design. This is the backup/restore/promote design for a
disconnected, air-gap-first SOC: a consistent, signed, content-addressed image of
the whole node, a fail-closed restore, and an audited follower→writer promotion —
all local-first, no mandatory network.

## What is captured

A node's durable state is three stores with **no cross-store transaction**:

- the **warehouse** (`store.warehouse_dir`) — the skade/Iceberg lakehouse:
  immutable content-addressed data files + `catalog.redb`, the mutable snapshot
  pointer;
- the **state DB** (`store.state_db`) — a redb database (cases, env facts,
  registries, budgets, ingest-sequence state, …);
- the **audit ledger** (`audit.dir`) — the append-only, ed25519+blake3 chained
  tamper-evident log.

## Two ways to take one

Both produce the same kind of image, and `verify`, `restore` and `promote` do not care
which it was.

### While garmr runs: the schedule

```toml
[backup]
interval_secs = 86400        # once a day
dir = "/mnt/backup/garmr"    # another disk, or a mounted share
keep = 7                     # delete the oldest beyond this many; 0 = never delete
include_cold = true          # the archives of older events too
```

The first is taken a minute after the start if there is none, and after that counted from
the latest one, so restarts do not put it off. Nothing stops meanwhile.

The three stores have no transaction in common. What makes them fit together is the order
they are captured in:

1. **Events.** The writer, between two commits, gives every file the table consists of a
   second name (a hard link in `<warehouse>/.backup-pin`) and copies the catalog. That
   takes a moment and no room. The copying then works from those names for as long as it
   needs, whatever compaction deletes meanwhile. If a file the table refers to is missing,
   there is no backup but an error.
2. **State**, as a dump in one read transaction. After the events, because the state says
   which events have been sealed into archives, and compaction drops those from the
   events. The other way round, an image could lack events without knowing of the archive
   that has them.
3. **Cold archives**, if included, after the state that lists them.
4. **The audit ledger** last. Its closed segments are copied first; the open one is copied
   while nothing can be appended.

An image is built as `garmr-<time>.partial` and gets its name when it is complete, signed
and on disk. It is refused if it would leave less than 5 % of the disk free. A failed or
late backup is a problem that garmr [alerts about](operations/configuration.md), and the
console shows the latest one under System, Health & alerts.

### With garmr stopped: `garmr backup create <dir>`

The single-writer interlock is the **redb exclusive file lock**. `garmr backup create`
acquires it over `state.redb` and the warehouse `catalog.redb` with a NON-destructive
probe (`try_acquire_exclusion`). A live `serve` holds those locks, so create refuses, and
the held guard blocks a writer from starting mid-copy. Nothing changes during the copy, so
the three stores are of the same instant.

## The signed manifest

`backup.json` is a `SignedBackup` over a `BackupManifest`
([`garmr_core::backup`](../crates/garmr-core/src/backup.rs)) that binds ONE
recoverable point: the warehouse (`current_snapshot_id`, metadata location, and
the **absolute warehouse path**), the ledger (`head_seq` + `last_record_hash`),
the state DB (digest of the file or the dump), and every copied file by BLAKE3 digest. The body
is hand-framed (domain-separated, fixed field order, entries sorted) and
ed25519-signed with the audit key. The embedded public key is a display copy —
**never a trust root**; verification requires an out-of-band trusted key.

## Secrets are never captured

The ledger is copied by the SAME allow-list as `garmr audit export` — `segments/`
+ `checkpoints/` + `public_key.hex`, **never `signing.key`**. A denylist
(`signing.key`, `*.key`, `*.pem`, live `garmr.toml`) runs over the whole staged
tree and **fails the build closed** if any secret path slipped in (a create-time
check, not a silent filter). The state DB's `auth` table does hold the
session-cookie MAC key — that is legitimate node state you want to restore, so the
backup captures it; **treat the artifact as confidential and keep it on trusted,
encrypted-at-rest media.**

So keep these somewhere else, such as a password manager. Without them a backup restores
the data but not the installation:

| What | Why |
|---|---|
| `garmr.toml`, `garmr.env` | the settings, and the tokens people and log sources use |
| `signing.key` in the audit directory | without it the ledger goes on with a new key, and `garmr audit verify` no longer accepts the old part |
| the content of `public_key.hex` | what you check a backup against; the one inside it proves nothing |

The logins of log sources (`[ingest] collectors_file`) are in the image: digests of their
tokens and the key of the digests, not the tokens. Restoring puts them back only where
there are none, so that a token that was revoked after the backup stays revoked.

Every image has a `HOW-TO-RESTORE.txt` with the commands.

Erasing a person with `garmr erase` does not reach into images that exist. Keep only as
many as you need, and erase again after restoring one that is older than the erasure.

## Restore: verify-before-apply, atomic, fail-closed

`garmr backup restore <dir> --key <hex>` writes nothing to any target until every
check passes, in order:

1. full `verify` (signature, self-digest, per-file digests + strict-extra +
   symlink/escape rejection, ledger cross-check) — a trusted key is required;
2. `degraded` / garmr-version guards (`--accept-degraded` / `--force`);
3. **path binding** — the target warehouse's canonical path must equal the
   ABSOLUTE path baked into the backup. Iceberg data locations are absolute, so
   restoring elsewhere would resolve **no data** despite matching digests, or, on the
   machine the backup was taken from, the data of the original. Refused fail-closed,
   or with `--force` a loud warning: for the same directory under another name, such as
   a bind mount, or for a [copy beside the original](#a-copy-beside-the-original);
4. **never overwrite a live node** — a bare redb probe fences the target; a live
   `serve` ⇒ refuse.

Then each subsystem is staged into a same-filesystem sibling, as a pristine byte copy
or, for a state dump, as a new database made from it, and applied atomically: the live target is moved
aside to `*.pre-restore-<ts>` and the staging renamed into place, with full
rollback on any error. After the swap a **resolvability probe** opens the restored
node read-only and runs a bounded scan at the pinned snapshot; on failure it rolls
back and leaves the target untouched. `--dry-run` verifies + prints the plan.

A restored node is a read-only **follower**: restore writes a `state.redb.restored`
marker, and `serve` refuses to open writable while it exists. Full-text + semantic
search are derived and NOT captured — a restored node has cold search until
reindex. The prior data is preserved under `*.pre-restore-<ts>` (garmr never
hard-deletes).

## A copy beside the original

A backup restored with `--force` into another directory, on the machine it was taken
from, reads the events from the files of the original. It sees them as they were when
the backup was taken, until the original has compacted them away. Nothing is written or
deleted there: the copy refuses new events, and `serve` does not start with it as a
writer. `garmr compact` gives it files of its own, and from then on it is a store like any
other. Run that soon after the restore.

## HA promotion

`garmr backup promote` turns a restored follower into a writer:

1. **fence** — a bare redb probe proving the lock is FREE on `state.redb` +
   `catalog.redb`; if held, the old writer is still up ⇒ refuse. This is the
   concrete, local, network-free anti-split-brain gate.
2. **audited transition** — a fail-closed `ha.promote` record (refused if auditing
   is disabled), so every promotion survives `garmr audit verify`.
3. clear the restored marker; `serve` then opens writable and a second writer on
   the same store hard-fails (exactly-one-writer, enforced by the OS lock).

## Runbook

```
# on the standby, after confirming the old writer is DOWN:
garmr backup restore /media/usb/garmr-backup --key <audit-pubkey-hex>
garmr backup promote --reason "failover 2026-07-25"
garmr reindex          # full-text search starts out empty
garmr serve
```

You lose what came in after the latest backup, and the time it takes to copy it back.
Restoring is the same work whether it is a drill or not: do it once on a spare machine with
the same paths, before you need it.

## Honesty: what is NOT proven

The redb-lock fence is authoritative only on a **single host**. True multi-node
failover (separate hosts sharing an object store) still relies on the operational
runbook and stays **UNVERIFIED**, exactly as [ha-design.md](ha-design.md)
documents.

The scheduled backup is tested by taking one while events come in and are compacted, with
replaced files deleted at once, and restoring it. It has not been run on a large
installation: how long it takes, and what the extra reading does to one that is busy, is
unknown.
