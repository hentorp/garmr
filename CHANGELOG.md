<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: CC-BY-4.0
-->

# Changelog

All notable changes to Garmr are recorded here. Pre-1.0 releases carry **no
compatibility guarantee** — schemas, configuration keys, and APIs may break
between pre-releases.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with
alpha pre-release identifiers.

## [Unreleased]

What `main` has on top of `v0.1.0-alpha.1`. Earlier syncs are in the git history; this
section starts with the largest of them.

### Before you upgrade an installation

- **Take a backup first.**
- **The next `garmr erase --apply`** also empties the cases of earlier erasures. That
  cannot be undone. Run it without `--apply` first: it lists them.
- **Everyone logs in once more.** Sessions from earlier versions are not accepted.
- **An API that was open is closed** if passkeys or single sign-on are configured, also
  without `GARMR_API_TOKEN`.
- **Close the data directory.** An existing one keeps its permissions: run `chmod o-rwx`
  on it, and take over `UMask=0077` from `packaging/garmr.service`.
- **MCP servers** no longer inherit garmr's environment. Name what they need in
  `inherit_env`.
- **Loki (`loki-compat`):** without collectors, `serve` does not start with `loki_bind`
  open to the network.
- **Commands that write to the audit ledger** (`erase`, `retention`, `ha promote` and
  others) need `serve` stopped.
- **Vector on a Linux host:** some services get another name, so that the rules for them
  match. That looks like new sources for a day.
- **The `garmr-graph/cozo` feature is gone.** No shipped build had it.

### Added

- **Encrypted transport** for the console and API, native ingest and syslog, with client
  certificates for log senders ([tls](docs/operations/tls.md)).
- **`garmr init`** sets up a new installation in a directory of its own
  ([first-run](docs/setup/first-run.md)).
- **Backups on a schedule while `serve` runs**, which can be restored
  ([backup-design](docs/backup-design.md)).
- **garmr reports its own problems** to every notification channel: no events, a full
  disk, failing compaction or backups, an expiring certificate.
- **Log formats and rules** for Windows, Microsoft 365, Entra ID, FortiGate, Cisco ASA and
  CEF. Most are tested against the vendors' documentation only
  ([source-onboarding](docs/operations/source-onboarding.md)).
- **Incident reports to an authority** with deadlines (the Swedish Cybersecurity Act,
  NIS2, GDPR), and a report on which kinds of security events each system sends.
- **A queue to work from:** cases can be closed and reopened, known activity can be noted,
  and the queue can be read most severe or most unusual first. `garmr learn rank` replays
  the stored cases to tell which order would have served you.
- **Invitations:** a colleague registers a passkey through a link that works once.

### Changed

- **The console is simpler.** A case page has what happened and garmr's assessment beside
  the decision, times are on your own clock, the queue and the log can be read on a phone,
  and the texts are plain sentences. The settings show what can be changed first.
- Compaction rewrites only the files that need it, and no longer stops ingest.
- `garmr pgaudit-ship` parses the log on the database host, so the rules about database
  users work on what it sends. Upgrade it there too.
- SQL queries have limits on memory, temporary disk and the size of the answer, and
  detection has its own share.

### Fixed

- **Moving the events to another disk, with a link or a bind mount where they were,
  deleted every event at the next start.** Nothing outside the node's own warehouse is
  deleted now.
- `garmr erase` also empties the cases about what is erased, and the findings.
- **The console no longer has "Benign" chosen beforehand** when a case is closed, so one
  click cannot dismiss a case nobody has judged.
- Tabs, headings and keyboard scrolling in the console work with a screen reader and
  without a mouse.
- Times in the console are on your own clock. Log times were in UTC and others were
  not, with nothing to tell them apart.
- "Heighten monitoring" on a user turned the behaviour detectors off for that account. It
  is now called what it does: what garmr has learned is set aside.
- Saving settings in the console could keep garmr from starting on an endpoint that
  costs money: an empty `agent.prefilter_model` was taken for a model without a price.
- Only one process at a time can write to an audit ledger.

### Security

- Limits on what a request, a syslog sender or a login attempt can use up.
- Erasures, expiries, legal holds and promotions are in the audit ledger, without the
  erased value.

## [v0.1.0-alpha.1]

First public alpha. Evaluate in an isolated lab; this is not ready to be your
only line of production defence.

### Added

- Log ingestion (syslog, NDJSON over HTTP) into an Iceberg columnar lakehouse
  queryable with SQL, plus optional Loki-compatible and Arrow Flight receivers.
- Sigma-based detection, correlation rules, and a PostgreSQL/pgAudit parser with
  SQL-aware analysis.
- User-behaviour analytics: per-entity baselines, anomaly scoring, risk-based
  alerting, and silence detection.
- Tamper-evident audit ledger — hash-chained and ed25519-signed, verifiable
  offline.
- Full-text search, optional semantic search, and a link-analysis graph with
  attack paths.
- A read-only, propose-only LLM investigation agent, also reachable over MCP.
- Air-gapped operation: `GARMR_AIRGAP=1` closes a single egress chokepoint and
  overrides any `[route.egress]` allowlist.
- Web console (Leptos/WASM) as the single supported console.
- Supply-chain tooling: CycloneDX SBOM, `cargo deny` gates, reproducible release
  script, and signed air-gap bundles.

### Security

Secure-default behaviour verified by tests in this release:

- Native HTTP ingest and Arrow Flight ingest **fail closed** on a non-loopback
  bind when no collector authentication is configured — `garmr serve` refuses to
  start rather than serving an open ingest port.
- Native ingest authenticates the collector bearer token **before** decoding the
  body, allowlists the sources a collector may assert, rejects the **whole**
  batch when any event names a forbidden source, and stamps the trusted
  collector id server-side.
- Native ingest enforces request-body (8 MiB), events-per-request (50 000),
  message (256 KiB), and field-value (64 KiB) limits.
- Arrow Flight authenticates against the same collector registry, never trusts
  the legacy self-declared collector header, and enforces per-batch, per-stream,
  and receive-timeout caps.
- The query/console API fails closed on a non-loopback bind without
  `GARMR_API_TOKEN`.
- `/api/audit/status` and `/api/audit/verify` require admin credentials.
- Anonymous passkey login failures no longer write one durable audit record
  each; they are coalesced per window.

### Known limitations

Read [`docs/security/known-limitations.md`](docs/security/known-limitations.md)
before deploying. In brief:

- The optional **Loki-compat** receiver has **no authentication**, no
  fail-closed bind gate, no source binding, and no garmr-enforced size limits.
- **No listener has built-in TLS**, and none has request-frequency rate
  limiting; both must come from a reverse proxy or the network layer.
- `garmr pgaudit-ship` ships **raw** csvlog rows to native ingest — the pgAudit
  parser and SQL analysis run only in `garmr replay` and on the live Loki
  adapter, so the typed audit record projected from `pgaudit-ship` events is
  largely empty.
- Arrow Flight is **experimental** and off by default.
- Multi-node HA failover is unverified; online backup capture is deferred;
  response actions ship empty and require human approval.

### Release-preparation hardening

Changes made while preparing this public release:

- Reconciled the public security documentation with the code. The
  known-limitations page had been listing already-fixed issues as live
  vulnerabilities while omitting real ones; every claim is now checked against
  the implementation, with the covering test named.
- Corrected the README quick start, which claimed `garmr serve` "binds loopback
  by default". The query API does; native ingest binds `0.0.0.0:3100` and
  requires collector authentication there.
- Documented the pgAudit partial wiring described above, which was previously
  implied to be a full semantic path.
- Pinned every external GitHub Action to a full commit SHA, and added a CI gate
  that rejects unpinned actions.
- Made the CI `trunk` download checksum-verified against both an in-repo pin and
  the publisher's published digest.
- Added `scripts/check-doc-consistency.sh` (74 checks) so documentation claims
  cannot silently drift from the code, and wired it into CI.
- Added wire-level tests for native ingest authentication, which previously had
  none.
- Made CLA agreement a required, checked step rather than an optional one.

[Unreleased]: https://github.com/hentorp/garmr/compare/v0.1.0-alpha.1...main
[v0.1.0-alpha.1]: https://github.com/hentorp/garmr/releases/tag/v0.1.0-alpha.1
