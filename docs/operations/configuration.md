# Configuration & the Configuration Center

garmr is configured through a compiled-defaults → base TOML → generated override →
`GARMR_*` env chain, and the **Configuration Center** (System → Configuration in the
web console) is the read/write surface over it. This document covers how config is
resolved, what you can change from the console, and how changes take effect.

## Precedence

Effective config is resolved in this order (later wins):

1. **Compiled defaults** — every field has a sensible default.
2. **Base TOML** (`--config` / `GARMR_CONFIG`, else `garmr.toml`) — operator-owned,
   hand-edited, the source of truth for install-time settings.
3. **Generated override** (`<state-dir>/garmr.override.toml`) — machine-written by
   the console's config-write path; never hand-edit it.
4. **`GARMR_*` environment** — wins over the file layers for the fields it maps.
5. **`GARMR_AIRGAP`** — a hard security override read directly from the env, *not*
   part of the figment chain, so the override layer can never disable airgap.

If the override file is malformed or corrupted, `Config::load` is **fail-soft**: it
logs a warning and falls back to base + env, so a bad override can never brick the
offline/recovery commands (`audit verify`, `backup`, `query`).

## Reading config (Configuration Center)

Each setting shows its **effective value**, **source** (file/default vs an
environment override), **reload class**, and any restart/airgap notes. Secret
values are never shown — only whether one is configured. The whole surface is
admin-gated.

Reload classes:

| Class | Meaning |
|-------|---------|
| `immutable` | Fixed at install (store paths, node identity). Never editable from the console. |
| `restart` | Read once at startup; a restart applies a change. |
| `governed` | A governed artifact (policies/catalog) — draft → approve → promote hot-swaps it. |

## Limits on SQL queries

Anyone who may query can write a query that reads everything. These limits keep it from
taking the process down, and detection with it.

```toml
[query]
memory_mb    = 0       # 0 = an eighth of the memory there is, 256 MB to 8 GB
spill_max_mb = 8192    # temporary disk space per query; 0 turns it off
```

- `memory_mb` covers sorting, grouping and joining. There are two such pools: one for
  people and the agent, one for detection (correlation, anomaly, baseline and
  environment rules). They also queue and run apart, so a heavy query in the console
  cannot delay an alarm. Count on twice the value.
- When the memory is used up, a query continues in temporary files beside the state
  database, in `query-spill-<pid>`. It never takes more than a quarter of the free disk.
- A query that still does not fit stops with status 422 and a text that says which limit
  it met. The usual remedy is a time filter, fewer columns or a `LIMIT`.
- A query that is stopped by the time limit in the middle of a very large join can keep
  computing for some minutes. Other queries in the console wait meanwhile. Detection and
  ingest do not.
- An answer from the API holds at most 32 MiB besides its row limit. A longer one is cut,
  and has `"truncated": true`.

## Notifications, and garmr watching itself

Three kinds of message go out on every channel that is configured (Matrix, a webhook,
mail):

- **Cases** that a person has to look at, with or without a language model.
- **Deadlines**: cases past their `[cases.sla]` limits, and
  [reports to an authority](incident-reporting.md).
- **Problems with garmr itself**: nothing has been received for an hour, events cannot be
  stored, the disk is filling up, a backup failed or is late, compaction keeps failing, no
  detection rules are loaded, the certificate is about to expire, or the configuration has
  settings garmr does not know. Each is said once, again once a day while it lasts, and
  once more when it is over.

```toml
[route]
console_url = "https://garmr.example.com"   # puts a link to the case in every message
alert_quiet_minutes = 60                    # no events for this long is a problem; 0 = never
alert_disk_free_percent = 15                # less free disk than this is a problem; 0 = only
                                            # when under 5 % are left
```

| Channel | Environment |
|---|---|
| Webhook (Slack, Teams, Discord, ntfy, your own) | `GARMR_WEBHOOK_URL`; `GARMR_WEBHOOK_ALL=1` for more than what is urgent |
| Mail | `GARMR_SMTP_HOST`, `_PORT`, `_FROM`, `_TO`, `_USER`, `_PASSWORD`; `GARMR_SMTP_STARTTLS=1` for port 587, `GARMR_SMTP_ALL=1` for more than what is urgent |
| Matrix | `[matrix]` and `GARMR_MATRIX_TOKEN` |

`GARMR_SMTP_PLAINTEXT=1` sends mail without encryption, for a relay on the same machine. A
mail or webhook setting that is half done is reported at startup and not silently ignored.

Try it before you need it: **System, Health & alerts** in the console has a button that
sends a test message and shows what each channel answered. `garmr notify-test` does the
same from the command line.

The webhook gets JSON with `text`, `subject`, `escalate`, `severity`, `disposition`,
`case_id`, `rule`, `host` and `link`. A case that no model has looked at has the
disposition `needs_human`.

`GET /api/operations` has the current problems and the channels, for a monitoring system
of your own. If garmr stops altogether it cannot say so: let something outside it ask
`/health/live`, and systemd start it again (the shipped unit does).

## The queue

**Investigations** opens on the cases that are still open. It can be read in three orders:

- **Newest first**, as before.
- **Most severe first.**
- **Most unusual first**: what this installation has seldom seen comes before what it sees
  every day, with half of the places for severe cases, one in ten for a random pick, and the
  reason beside each case. No model is involved, nothing is hidden and nothing is closed.

Would the last one have shown your own incidents sooner?
[`garmr learn rank`](../architecture/learning-plane.md#reading-order-report-garmr-learn-rank)
replays it on the cases in the store.

For something you expect, such as a weekly vulnerability scan, choose *Expect this from …
again* on the case. New cases from that rule and address still open and come last in the
suggested order, until the note runs out, after half a year at the latest. The notes are
under **Detections, Known activity**.

## Changing config (validate → apply → roll back)

The console edits a **deny-by-default** allow-list of safe operational settings
(retention, model, budget, prefilter model, max tokens/iterations, detector
toggles, risk threshold, cold-tier settings). Everything else — capability fields
(the executor argv templates), identity, store paths, egress, the audit ledger,
and secrets — is **refused**, so a console change can never grant a new capability.

The flow (each step is a real API call, all Admin + audited):

1. **Change** the settings under System → Configuration. Nothing is saved yet.
2. **Check changes** (`POST /admin/config/validate`) — a dry-run that parses + type-checks
   the change, refuses non-editable and domain-invalid values (e.g. a non-positive
   `risk_threshold` with RBA on, or a zero `max_tokens`), and previews the diff
   (from → to, reload class) + restart requirement + any env-shadow warnings.
3. **Save changes** (`POST /admin/config/apply`) — Admin + `config:write` scope + step-up +
   a fail-closed audit record. Persists a new **versioned revision** (atomic,
   0600, fsync'd) and swaps the active override.
4. **Go back to it**, under *Earlier versions*, re-applies any earlier revision as a
   new revision (linear history; nothing is rewritten).

Changes are read once at startup, so every response carries an honest
`restart_required`.

## Restart-pending

After an apply, the console shows a **"restart pending"** banner (with the exact
command, `systemctl restart garmr`) whenever the persisted override differs from
what the running process loaded. It clears after a restart. The daemon records its
startup override hash and compares it to the on-disk override to detect this.

Self-restart from the console is intentionally not offered: the service runs as an
unprivileged user with no permission to restart its own unit.

## Offline-only operations

Some operations require the daemon stopped (single-writer store) or host access:
compaction, reindex, restore, and promote. The Configuration Center shows an
**honest panel** for these — why each is offline, the exact host command, its
prerequisites, and cheap status — but it never runs them.

## Related

- [Secret storage](../security/secret-storage.md)
- [Configuration recovery](configuration-recovery.md)
- [First-run setup](../setup/first-run.md)
