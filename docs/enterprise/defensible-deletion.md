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
   deletion of evidence is indistinguishable from tampering. Only with auditing
   turned off (`[audit] enabled = false`) is there no record.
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

**Erased text stays in some files for a while.** An erasure rebuilds the events table, and
the files of the old one stay until garmr is started again. The full-text index only marks
a document as deleted: its text stays in the files of the index until they are merged,
which can take long. No query or search reaches any of this, and `complete` does not count
it. To remove both at once, run `garmr reindex` after the erasure.

**An erased subject is no longer known to be compromised.** garmr remembers that through
its cases, and an erasure [empties them](#cases-and-findings). From then on they do not
raise the risk score of the host, and do not keep the address, host or user out of what
garmr learns as normal.

**What looks at many rows can still see a late one.** A late row of an erased subject
opens no case itself, but it stays in the hot table until the next compaction. A
correlation rule, a volume baseline or a hunt that runs before that counts it in. The case
it then opens is dated after the erasure, which does not cover it. Erase the same subject
again to empty it.

**A case waits for the next erasure.** Compaction removes late rows but changes no case. A
case about a row that a legal hold kept stays as it is when the hold is released. The next
`garmr erase --apply` empties it, whatever that one erases.

**Some cases are dated by garmr.** A case that garmr built from many rows has the time
it was made, not the times of the rows. Examples are cases from correlation rules,
volume baselines, risk scores and hunts. An erasure with `--to` does not reach one that
was made later than that.

**Other records can name the subject too.** They are neither removed nor counted, and
`complete` says nothing about them:

- the erasure itself, which has to keep the value to recognise a late row;
- the text of cases about something else, and of what is recorded about those cases;
- outcomes, feedback, missed detections and mistakes that were recorded without a case,
  or about a case that has been pruned since, and the response actions of such a case;
- hunt reports, silences for a host, stored questions, and rule proposals, which quote log
  lines they were tested on;
- notes about known activity, which name a source address; the list of who has sent logs,
  which names hosts; and the answers in incident reports, also about a case that is emptied;
- the learned environment and the application-audit profiles, where those are on;
- the audit ledger, which names the host of each case and finding that `serve` has
  recorded. It is tamper-evident, so nothing in it can be removed.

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

An erasure is **recorded in the audit ledger first**, on the same terms as an expiry.
Nothing can be removed from the ledger, so the record does not hold the erased value. It
names the field, the reason and the id of the tombstone described below, which has the
value. A reason that quotes the value is left out of the record as well. Give the reference
of the request as the reason, and not a name.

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
and attacks again is in the log again, and raises alerts again. `--to` sets another end.
One in the future also keeps alerts about the subject away until then. Without `--to`, a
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
`garmr erase --apply`, which applies every tombstone to the hot table, the full-text
index, and the cases and findings. `garmr compact` does not apply them: it keeps every
row.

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
matched, in the store or in the index. Cases and findings are matched in the same way.

Cold archives are **rewritten in place**: each overlapping archive is thawed
(fetched from the object store if the local copy was dropped at seal time),
its checksum verified *before* its contents are trusted — a rewrite of
tampered bytes would launder the tampering into a fresh, correctly-checksummed
archive — then filtered and resealed, with the manifest recording the checksum
transition. Replacement is installed before anything is destroyed, so a crash
mid-rewrite leaves either the old archive or the new one, never neither.

### Cases and findings

A case keeps a copy of the event it is about, and so does a finding. A finding holds no
decision, and is deleted. A case is also the record of what was found and decided, so it
is **emptied**:

| Goes | Stays |
|---|---|
| the event: host, address, user, message and every other field | the time of the event |
| the text of the transcript, the notes, the rationale and the proposed action | when each was written, and by whom |
| the tags, apart from the two for a missed SLA | the id, the rule, the level and the linked cases |
| the text of the predictions, decisions, outcomes, feedback, missed detections, mistakes and response actions recorded about it | their dispositions, severities, states and times, and who recorded them |

A text that went reads `[erased]`. Who decided stays, also if that is the erased user. A
rule that is named after a host or a user, as the ones for risk scores are, loses the name.

An open case is also closed, since there is nothing left in it to investigate. Its
transcript ends with the id of the erasure and the state the case was in. A response
action that was waiting is refused if someone tries to run it.

**This cannot be undone.** The dry run lists each case with its state, so look there for
one that is still being worked on. It lists the cases of earlier erasures as well, because
`--apply` empties those too. After an upgrade from a version that left cases alone, that
can be all of them.

Detection skips what an erasure covers. A late row of an erased subject opens no case,
gives no finding, and does not start a re-alert window.

### The certificate

The command writes a **deletion certificate** (JSON): the predicate, rows
erased, remaining matches after verification, the full-text semantics used,
the path of the semantic index and whether one was deleted there,
and every cold archive scanned with its checksum transition — zero-delta
archives included, so "we checked" is distinguishable from "we skipped". An
archive whose rewrite failed is named as **pending** and `complete` stays
`false`; the tombstone is already persistent, so a re-run retries it.

It names the cases that were emptied and the ones that still have a matching event, and
gives the number of findings for both. `complete` is `false` while anything remains: a
case or a finding that is dated after the erasure, or one that garmr cannot read. A record
about a case that cannot be read is named too, and has the same effect, because it may be
about one of these.

## What is not here yet

Automatic expiry on a schedule. Expiry and erasure are operator-run commands
today, deliberately: the first version of an irreversible operation should be
one a human types.
