<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: AGPL-3.0-only
-->

# Metrics and probes

garmr exposes Prometheus metrics at `/metrics` and a readiness probe at
`/ready`, on the same listener as the read API (`ingest.api_bind`, default
`127.0.0.1:3110`). Nothing new needs to be installed or enabled — both are
served by `garmr serve`.

## The three endpoints, and why they differ

| Endpoint | Auth | Answers | Use it for |
|---|---|---|---|
| `/health` | public | "the process is running" | liveness probe, restart-on-failure |
| `/ready` | public | "this node can serve reads" | load-balancer / kubelet readiness |
| `/metrics` | **authenticated** | the full metric set | Prometheus scraping |

`/health` is liveness and `/ready` is readiness, and conflating them is how a
node that is alive but cannot answer queries keeps receiving traffic. `/ready`
touches the state store — the dependency whose absence makes every read fail —
and returns `503` with a short reason when it is unavailable. It deliberately
does **not** run a warehouse query: a readiness probe that scans the lake pulls
nodes out of rotation exactly when they are busiest, turning a slowdown into an
outage.

### Why `/metrics` needs a token

A scrape names every configured collector, this node's HA role, and the shape of
the estate. That is posture: it tells an attacker which source to impersonate,
and which one nobody would notice going quiet. Prometheus supports per-job
credentials, so the cost is one line of scrape config.

`/ready` stays public because a probe cannot hold a credential and its body is a
single bit plus a fixed string.

## Scrape configuration

```yaml
scrape_configs:
  - job_name: garmr
    scheme: http        # https with [tls]; add tls_config.ca_file for your own CA
    static_configs:
      - targets: ['127.0.0.1:3110']
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/garmr-token   # a garmr API token
```

Use a read-scoped machine credential (see `docs/security/api-credentials.md`),
not the admin token: scraping is a read.

## What is exported today

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `garmr_build_info` | gauge | `version` | always 1; the running version |
| `garmr_ha_role` | gauge | `role` | always 1; `writer` or `follower` |
| `garmr_ingest_seq_gaps` | gauge | `collector` | confirmed-lost sequence numbers |
| `garmr_ingest_seq_outstanding` | gauge | `collector` | seqs below the high-water mark not yet seen (lost **or** in flight) |
| `garmr_ingest_seq_replays` | gauge | `collector` | replayed sequence numbers |
| `garmr_ingest_seq_age_seconds` | gauge | `collector` | seconds since this collector's sequence state advanced |
| `garmr_http_responses_total` | counter | `route`, `status` | responses by route template and status class |
| `garmr_http_request_seconds` | histogram | — | API latency |
| `garmr_ingest_received_total` | counter | `path` | events received per ingest path, before dedup |
| `garmr_ingest_committed_total` | counter | `path` | events durably committed, after dedup |
| `garmr_ingest_nacked_total` | counter | `path` | batches NACKed (the sender retries) |
| `garmr_ingest_dedup_dropped_total` | counter | `path` | at-least-once duplicates dropped |
| `garmr_ingest_commit_seconds` | histogram | — | enqueue-to-durable-ack commit latency |
| `garmr_pipeline_channel_depth` | gauge | `channel` | sampled ingest-channel depth |
| `garmr_ingest_seq_marks_dropped_total` | counter | `observer` | sequence marks dropped on a full observer queue (gap detection degraded) |
| `garmr_compaction_runs_total` | counter | `outcome` | compaction runs, `ok` or `failed` |
| `garmr_fulltext_index_failures_total` | counter | `stage` | best-effort indexer failures |
| `garmr_source_staleness_seconds` | gauge | `source` | seconds since this source last delivered |
| `garmr_source_ingest_lag_seconds` | gauge | `source` | ingest_time − event_ts on the source's newest events |
| `garmr_source_events_window` | gauge | `source` | events from this source in the refresh window |
| `garmr_env_held_back_events` | gauge | `loop` | events dated in the future that the environment `learn` or `detect` loop has not examined yet |
| `garmr_ingest_future_clamped_total` | counter | `path` | events dated more than 5 minutes ahead of this server's clock, stored with the time they arrived (see below) |
| `garmr_syslog_received_total` | counter | `transport` | syslog messages accepted, over `udp`, `tcp` or `tls` |
| `garmr_syslog_dropped_total` | counter | `transport`, `reason` | syslog messages read and thrown away, e.g. `not_allowed` for a UDP sender outside `ingest.syslog_allow` |
| `garmr_syslog_truncated_total` | counter | `transport` | syslog messages cut at `ingest.syslog_max_line_bytes` |
| `garmr_syslog_connections_closed_total` | counter | `transport`, `reason` | syslog connections garmr refused or closed: `not_allowed`, `too_many_connections`, `tls_handshake`, `idle`, `framing` |

Always export and alert on `garmr_ha_role`. A follower serves reads only, so its
scrape shows no ingest and no detections — which reads exactly like a writer that
has died. Without the role label, one of those two alerts is always wrong.

`garmr_ingest_seq_age_seconds` is the gone-dark signal, and it is the metric
that makes garmr's own "a source stopped reporting" detection visible in *your*
monitoring rather than only in garmr's cases.

`garmr_ingest_future_clamped_total` above zero means that a sender's clock is wrong.
An event with a date ahead of time would otherwise keep matching correlation rules
until that date. It gets the time it arrived, and the date it came with is kept in the
field `original_ts`. Fix the clock: its events cannot be ordered with the others.

### The shipped alert rules

[`garmr-alerts.rules.yml`](garmr-alerts.rules.yml) ships eight rules ready to
load, every threshold carrying the assumption it encodes. All ingest alerts are
**gated on the writer role** (`and on() garmr_ha_role{role="writer"} == 1`): a
follower serves reads only, so its scrape shows no ingest — which reads exactly
like a writer that has died. Without the gate, one of the two nodes is always
lying to on-call. Validate after edits: `promtool check rules`.

A drift-guard test in `crates/garmr-cli/src/api/metrics.rs` asserts every
metric name the rules and the dashboard reference exists in the export — an
alert whose metric was renamed silently never fires, so a rename fails the
build instead.

### Dashboard

[`grafana-garmr.json`](grafana-garmr.json) imports directly. Ten panels:
committed/NACK rates per ingest path, commit-latency quantiles, sampled channel
depth, per-source staleness and lag, confirmed sequence gaps, dedup drops,
compaction outcomes, API query latency.

### How the per-source gauges are produced

Staleness/lag/volume per source come from one warehouse query per minute, run
by a background task through the same bounded read lane as every other
consumer — **never on the scrape path**; a scrape is a read of atomics. The
families are cleared each refresh, so a decommissioned source disappears from
the export instead of freezing at its last value (a gone-dark alert that can
never clear is worse than none).

## Cardinality is bounded on purpose

Label values that come from the network can blow up the series count and take
the scraper down with the exporter. Every family whose labels are influenced
from outside is capped; increments past the cap land in a `<name>_overflow`
counter instead of creating series. A non-zero `_overflow` means something is
generating more label values than expected — investigate the producer, do not
raise the cap first.

Route labels are route **templates** (`/api/cases/:id`), never concrete paths,
and status is bucketed to its class for the same reason.

## Verifying an exposition change

The payload is rendered by a small hand-written exporter (no external crate — one
fewer dependency to vendor and audit for air-gapped installs), so its grammar is
covered by unit tests in `crates/garmr-core/src/metrics.rs`. If you have
`promtool` available, the authoritative check is:

```bash
curl -sH "Authorization: Bearer $GARMR_API_TOKEN" http://127.0.0.1:3110/metrics | promtool check metrics
```
