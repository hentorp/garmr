# HA read replicas — design & status

garmr is single-writer by design: exactly one process ingests, detects, and owns
the skade lakehouse (with its embedded catalog lock). That is a feature — it is
why the storage layer is simple and consistent — but it means a single node is
both the only reader-at-scale and a single point of failure. This is the M7-5 HA
work: **read replicas** that pull the writer's data and serve the read API,
giving horizontal read scale and a warm standby **without ever introducing a
second writer**.

> **Status: partial.** The ship/pull mechanism is implemented and unit-tested;
> the writer ship loop and the read-only follower serve path are implemented and
> compile. **True multi-node failover and consistency under concurrent write
> load are UNVERIFIED** — everything here has only been exercised on a single
> host. The "Known-unverified" section is explicit about what that leaves open.
>
> **Phase 13 (backup/restore + promotion).** A restored node is a read-only
> follower until an audited `garmr backup promote`, whose redb-lock fence is the
> concrete single-host anti-split-brain gate (refuses if a writer holds the lock).
> That gate is authoritative **on one host only**; cross-host failover still
> relies on the operational runbook and stays UNVERIFIED. See
> [backup-design.md](backup-design.md).

## Model — one writer, N read-only followers

```
        ┌──────────┐   ship snapshot    ┌───────────────┐
        │  writer  │ ─────────────────► │ object store  │
        │ (ingest, │   (warehouse +     │  bucket/ha/   │
        │  detect) │    MANIFEST.json)  │  MANIFEST.json │
        └──────────┘                    └───────┬───────┘
                                                │ pull (poll)
                                   ┌────────────┼────────────┐
                                   ▼            ▼            ▼
                              ┌─────────┐  ┌─────────┐  ┌─────────┐
                              │follower │  │follower │  │follower │
                              │read-only│  │read-only│  │read-only│
                              │  API    │  │  API    │  │  API    │
                              └─────────┘  └─────────┘  └─────────┘
```

- **Role** is `[ha].role` — `writer` (default) or `follower`. A follower is
  chosen *before* the writable store is opened, so two nodes can never both be
  writers by configuration.
- **No split-brain on writes.** A follower never ingests, never runs detection
  or the agent, and serves only the read surface. There is no write path to
  conflict, so the classic split-brain failure mode doesn't exist here — the
  worst case is a follower serving slightly *stale* reads.
- **Transport** is the same object store as the cold tier (`GARMR_S3_*`), under
  a separate `GARMR_HA_S3_PREFIX` (default `ha/`).

## The consistency contract — the manifest is the pointer

Iceberg data files are immutable and content-addressed, so shipping them is safe
to do incrementally and in any order. The only mutable thing is *which snapshot
is current*. So (see [`garmr-retention/src/ha.rs`](../crates/garmr-retention/src/ha.rs)):

- **Ship** uploads every data + metadata file first, then writes `MANIFEST.json`
  **last** — a monotonically-numbered list of the snapshot's files. Immutable
  `.parquet` already present at the same size is skipped (cheap incrementality).
- **Pull** reads `MANIFEST.json` **first**, materialises exactly the files it
  names into a staging dir (reusing already-local parquet), then swaps staging
  into place with a rename.

A follower therefore never observes a half-shipped snapshot: it sees either the
previous complete manifest or the new one, never a torn mix. This is
unit-tested (`ship_pull_roundtrip_and_snapshot_gating`): byte-identical
round-trip, snapshot-id gating, and incremental skip of unchanged parquet.

## Follower runtime

A follower loops: pull → if a newer snapshot landed, reopen the store read-only
(`Store::open` — no writer lock; it creates an empty local state/search and reads
the synced warehouse) and rebind the read-only API. The API is served with
`read_only = true`, which omits every mutating / model-spending route
(`/api/ask`, `POST /api/hunt`, `POST /api/rules/propose`) and the entire
`/admin/*` surface — a replica can neither burn LLM budget nor persist state.

Read scale comes from the events lakehouse (query, tail, attack coverage, graph
pivots over the shipped events). Analyst state (cases, risk) and the full-text
index are writer-side and start empty on a follower; a follower is a **query +
standby** node, not a full mirror of investigative state.

## Failover runbook (manual)

There is no automatic leader election (deliberately — auto-failover without
fencing is how you *get* two writers). To promote a follower:

1. **Fence the old writer** — confirm it is actually down (stop the unit; if the
   host is unreachable, ensure it cannot come back and resume ingest).
2. On the chosen follower, do a final `pull` to get the latest shipped snapshot.
3. **Stop `garmr serve` on that node, then take the writer lease**:
   `garmr ha promote --reason "..."`. The write is conditional on the lease's
   current version, so if two nodes promote at the same moment exactly one
   succeeds and the other is told it lost — a read-then-write would let both
   believe they won. The promotion is audited fail-closed before the lease
   moves. That is why `serve` has to be stopped: it has the audit ledger open,
   and only one process at a time can write to it. While `serve` runs, the
   ledger refuses the record, and the lease does not move.
4. Flip `[ha].role` to `writer` (and set `ship_interval_secs` if it will feed new
   followers), point ingest (the native endpoint / your collector) at it, and start
   `garmr serve`.
5. The promoted node opens the store writable and resumes the full pipeline.

### What the lease does, and what it does not

Every snapshot is stamped with the epoch that produced it. Two consequences:

- A **follower refuses** a snapshot whose epoch is below the current lease. This
  is the case a snapshot-id check cannot catch: a deposed writer keeps counting,
  so its next snapshot has a *higher* id than the follower holds, and without the
  epoch it would be applied — overwriting the promoted writer's history with the
  deposed one's.
- A **writer self-fences**: seeing a higher epoch than its own, it stops shipping
  and logs an error. Fail-stop is the deliberate choice — one node losing
  availability is recoverable, divergent history is not.

**The honest limit:** this is authoritative only while the object store is
reachable. A writer partitioned away from the bucket cannot observe that it has
been fenced, and keeps writing locally until it can. The lease is a guarantee
about what the *store* accepts, not a claim that split-brain is impossible under
partition. Step 1 above is still the real fence; the lease is what stops a
mistake there from silently corrupting history.

`garmr ha lease` shows the current epoch and holder.

The window of possible data loss is one ship interval (events ingested by the old
writer since its last ship). Tighten `ship_interval_secs` to shrink it, at the
cost of more object-store traffic.

## Known-unverified (needs a second node + load)

- **Failover has not been executed.** The promote path above is designed, not
  drilled. No measured RTO/RPO.
- **Torn catalog under concurrent write — mitigated, not yet drilled.** The
  redb catalog is mutable, so a ship racing a writer commit could capture a
  torn page (shadow paging keeps committed pages immutable, but a page freed by
  a later commit may be rewritten mid-copy). The ship path now copies the
  catalog privately and requires that COPY to open — redb's own validation plus
  recovery — before uploading, retrying with a fresh copy up to three times; a
  copy that never validates is shipped with a loud error rather than silently.
  Behind that, skade's heal-on-open still rolls a torn catalog back to its last
  good root on the follower. What remains unproven is the combination **under
  real concurrent write load on separate nodes**, and `validated_redb_copy`
  itself has no test that forces a torn copy.
- **Rebind blip.** Reopening on a new snapshot aborts and rebinds the API; a
  brief connection drop and a possible bind race are handled with a short delay,
  not proven under load.
- **The path has to be the same.** The events table holds the absolute path of its
  files, so `store.warehouse_dir` of a follower on another machine has to be that of the
  writer. On the same machine a follower with a path of its own reads the files of the
  writer, and writes and deletes nothing there.
- **Single-host only.** Everything was tested as one writer + one follower on the
  same box. Network partitions, clock skew, and real object-store latency/errors
  between distinct nodes are untested.

The honest summary: the **data-movement core is implemented and tested**; the
**operational HA story (failover, consistency under load) is designed but
unproven** and should be drilled on real nodes before anyone relies on it.
