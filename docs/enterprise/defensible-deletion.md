<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: AGPL-3.0-only
-->

# Defensible deletion of cold archives

garmr can expire aged cold archives and prove afterwards what it removed. This
page describes what that proof covers — and, just as importantly, what it does
not, because a deletion claim that a regulator can falsify is worse than no
claim at all.

## Expiring archives

```sh
# Always run the dry run first. It is the default for a reason.
garmr retention expire --older-than 400

# Then, having read the plan:
garmr retention expire --older-than 400 --apply
```

An archive expires only when its **whole window** is older than the cutoff — a
window straddling the boundary still holds retained data, so it stays.

Archives under legal hold are **always** skipped and **always** reported, before
anything else is printed. An operator running an erasure request has to be told
what was *not* deleted, or they will report a completion that did not happen.

```sh
garmr retention hold 2026-01-15            # place
garmr retention hold 2026-01-15 --clear    # release
```

## What a deletion actually removes

For each archive, in this order:

1. **An audit record, before anything is destroyed.** Fail-closed: if the
   tamper-evident record cannot be written, nothing is deleted. An unrecorded
   deletion of evidence is indistinguishable from tampering.
2. **The local file**, if one is present.
3. **The object-store copy**, when `GARMR_S3_*` is configured. This matters more
   than it looks: sealing uploads the archive and then drops the local copy to
   reclaim disk, so on an S3 deployment the bucket usually holds the *only*
   copy. If the remote delete fails, the manifest row is deliberately **kept**
   so a later run can still reach the object — dropping the row would strand the
   data with nothing pointing at it.
4. **The manifest row**, replaced in the same transaction by a deletion record.

## The deletion ledger

```sh
garmr retention deletions
```

Each record keeps the archive's id, **BLAKE3 checksum**, row count, byte size and
exact window, plus when and why it was deleted and which copies went. The
checksum is the point: the manifest row is where it lived, so deleting the row
without a tombstone would leave you able to say *that* something was deleted but
never *which bytes*.

A record whose copies did not all go is listed as `INCOMPLETE`, with a closing
summary. Do not report those as erased.

## Limits — read these before making a claim

**A restore resurrects deleted archives.** `garmr backup --include-cold` copies
the cold directory, the state dump includes the archive manifest, and a restore
puts both back. An archive deleted *after* a backup was taken will return if that
backup is restored. Deletion is therefore a statement about the live deployment,
not about your backup set. If an erasure request has to cover backups, it has to
be carried out against your backup rotation as a separate, deliberate act — and
until every backup taken before the deletion has aged out, the honest statement
is "removed from the live system, and scheduled to age out of backups by
<date>".

**Object stores keep copies you did not ask for.** Bucket versioning,
cross-region replication and provider-side soft-delete can all retain an object
after a successful `DELETE`. garmr issues the delete and records that it
succeeded; it cannot see, and does not claim, what the bucket does afterwards.
Check your bucket's versioning and lifecycle configuration before treating a
remote delete as final.

**A deletion record is not a media-sanitisation certificate.** It records what
garmr verifiably did: which object it deleted, which checksum that object had,
and when. Reclaimed redb pages, filesystem free-space and underlying storage
media are outside what any application can honestly attest to.

**Expiry changes hot-store pruning.** Compaction derives its prune ranges from
the cold manifest, so removing a manifest row means that window is no longer
considered sealed. In practice rows that old are long gone from the hot store,
but the interaction is worth knowing before enabling both on a young deployment.

## Targeted erasure

```sh
# Dry run first — always.
garmr erase --field src_ip --value 203.0.113.7 --reason "DSR-2026-041"
garmr erase --field src_ip --value 203.0.113.7 --reason "DSR-2026-041" --apply
```

Offline (`serve` stopped), selecting on a **closed set** of fields — `host`,
`src_ip`, `user` — because every field must be enforceable in the store, the
compaction hook and the search index alike. The value is exact, never a
pattern; an empty value is refused, not narrowed. An erasure whose time window
intersects a **legal hold** is refused outright — a partial erasure reported as
done is how "we erased them" becomes false.

The erasure places a **persistent tombstone** before deleting anything: every
subsequent compaction applies it again, so a late-arriving row matching the
erased subject — a retried batch, a collector that was offline, an imported
backlog — is removed at the next pass. The store *converges* to erased rather
than passing through that state once. This includes sources with a
`[[retention.class]]`: `hot_days` does not delay an erasure. Sealing applies the
tombstones too, so a late row that is still hot when its window is sealed does
not end up in the archive.

**An erasure ends when it is placed.** It removes events dated before that, also the
ones that arrive late, and keeps what happens afterwards: an address that was erased
and attacks again is in the log again. `--to` sets another end. Without `--to`, a
matching row that is already stored but dated in the future is kept, and the
certificate then says `complete: false`. An event whose source sent no readable time
is dated when it arrives, so a late one of those counts as new and stays. Erasures
placed by earlier versions end when they were placed too.

A **legal hold placed after the erasure** outranks the tombstone. A matching row in
the held window stays in the hot table until the hold is released, and the next
compaction then removes it. It stays even though the window is sealed: sealing
leaves an erased subject's rows out of the archive, so the hot copy can be the only
one. The held archive is not touched. This is the same rule as for a new erasure,
which is refused while a hold is in the way.

Tombstones apply whether or not `[retention].enabled` is set: an operator ordered
the erasure, and it is not part of the retention lifecycle. They do need automatic
compaction (`compact_snapshot_threshold` above 0, which is the default). It runs
under `serve` once enough new data has been written, so a late row can be read until
then. With automatic compaction off, late arrivals stay until the next
`garmr erase --apply`, which applies every tombstone to the hot table and the
full-text index. `garmr compact` does not apply them: it keeps every row.

Full text follows the store, in the erasure itself and at every later compaction.
The index keeps `host`, `src_ip` and `user` as exact, untokenized terms, so a
document is deleted only if its value equals the erased one and its time is inside
the erasure's bounds. An index created before garmr could filter it on time cannot
do that, and then `garmr erase --apply` stops before erasing anything and asks for
`garmr reindex`. A late row can be indexed just after the compaction that
removed it from the store; its document then goes at the next compaction.

The **semantic index** is deleted as a whole. It is the file a build with the
`semantic` feature searches by meaning: `semantic-vectors.bin` next to the
warehouse, or the path in `GARMR_SEMANTIC_STORE`. Each record has a host and the
full message but no `src_ip` or `user`, so it cannot be matched against an erasure.
The file goes before anything else is erased, and if it cannot be deleted the
command stops there. Every build does this, including one without the feature that
finds a file another build left behind.

Nothing is lost with the file, because it is built from the events table. Building
it again embeds every message in its window anew, which takes time on a small
machine. `serve` does that in the background when it starts, and a search by meaning
finds nothing until it is done. If `serve` runs without the model, run
`garmr embed-index`.

A new index leaves out everything an erasure matches, so a late row never
gets in, not even while it is still in the events table. A legal hold outranks the
erasure here too: a matching row in a held window can be in the index. Releasing the
hold therefore deletes the index once more, if anything has been erased.

`garmr erase` and `garmr retention hold --clear` read `GARMR_SEMANTIC_STORE` from
their own environment. If `serve` gets it from a unit file, give them the same value,
or they look in the wrong place. The certificate names the path and whether a file
was there.

An erasure matches these fields and nothing else. A row that only mentions the value
in its message text, without garmr having extracted it into the field, is not
matched, in the store or in the index.

Cold archives are **rewritten in place**: each overlapping archive is thawed
(fetched from the object store if the local copy was dropped at seal time),
its checksum verified *before* its contents are trusted — a rewrite of
tampered bytes would launder the tampering into a fresh, correctly-checksummed
archive — then filtered and resealed, with the manifest recording the checksum
transition. Replacement is installed before anything is destroyed, so a crash
mid-rewrite leaves either the old archive or the new one, never neither.

The command writes a **deletion certificate** (JSON): the predicate, rows
erased, remaining matches after verification, the full-text semantics used,
the path of the semantic index and whether one was deleted there,
and every cold archive scanned with its checksum transition — zero-delta
archives included, so "we checked" is distinguishable from "we skipped". An
archive whose rewrite failed is named as **pending** and `complete` stays
`false`; the tombstone is already persistent, so a re-run retries it.

## What is not here yet

Automatic expiry on a schedule. Expiry and erasure are operator-run commands
today, deliberately: the first version of an irreversible operation should be
one a human types.
