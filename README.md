<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: CC-BY-4.0
-->

<p align="center"><img src="docs/garmr.png" alt="Garmr" width="180"></p>

# Garmr

Self-hosted security monitoring and application auditing, written in Rust.

Garmr ingests logs and PostgreSQL/pgAudit activity, runs detection and
user-behaviour analytics over a columnar lakehouse, records findings in a
tamper-evident ledger, and gives you search, link analysis, and a read-only LLM
agent to investigate — all on your own hardware, air-gap included.

> **Alpha.** Evaluate it in an isolated lab. It is not ready to be your only line
> of production defence, and its ingest and API surfaces should not face untrusted
> networks without a reviewed, authenticated configuration. Expect breaking changes
> before 1.0.

## What it does

- **Ingest** — JSON over HTTP and syslog, encrypted, with formats for Windows,
  Microsoft 365, Entra ID, firewalls and PostgreSQL ([what each has been tested
  against](docs/operations/source-onboarding.md)), and optional Loki-compatible and Arrow
  Flight receivers. Everything lands in an Iceberg lakehouse you can query with SQL.
- **Detect** — Sigma rules, correlation, and SQL-aware PostgreSQL/pgAudit analysis.
- **Analytics** — per-entity baselines, anomaly scoring, and silence detection.
- **Audit** — findings and audit records are hash-chained and ed25519-signed, so the
  ledger can be independently verified.
- **Investigate** — one queue of cases, full-text search, optional semantic search, a
  link-analysis graph with attack paths, and an optional LLM agent (also available over
  MCP).
- **Report** — what each system [actually logs](docs/operations/log-coverage.md), and
  [incident reports](docs/operations/incident-reporting.md) for the Swedish Cybersecurity
  Act, NIS2 and GDPR, with their deadlines.

## Safety model

The agent is read-only. It queries, correlates, and *proposes* next steps; it never
approves or executes actions, and there is no automatic cloud fallback. Policy denial
is a separate signal from anomaly scoring — a high score is a reason to look, not a
verdict. External model calls are gated by an egress policy, and `GARMR_AIRGAP=1`
blocks every external route.

## Quick start (lab)

You need Linux, [rustup](https://rustup.rs) and a C compiler. The console also needs
[Trunk](https://trunkrs.dev) and the WebAssembly target: `cargo install trunk --locked`,
and `rustup target add wasm32-unknown-unknown` in this directory.

```bash
# 1. Build the program, and the web console
cargo build --release --locked
(cd crates/garmr-webui && trunk build --release)

# 2. Set up an installation in a directory of its own
./target/release/garmr init --dir ~/garmr --organization "Example Water AB" \
    --ui "$PWD/crates/garmr-webui/dist"

# 3. Start it
set -a; . ~/garmr/garmr.env; set +a
./target/release/garmr serve
```

`garmr init` writes the configuration, the detection rules, two login tokens, a token for
the first log source, and a systemd unit. It starts cautiously: a login on everything,
reachable from this machine only, no language model. It prints the commands that send a
first event and log in. Then follow the [first-run guide](docs/setup/first-run.md).

Without `garmr init`, the query API defaults to loopback (`127.0.0.1:3110`) and native
ingest to `0.0.0.0:3100`. `serve` then **refuses to start** on a machine with a routable
interface until you configure collector tokens or move `ingest.ingest_bind` to loopback.
That is deliberate: an open, unauthenticated ingest port lets anyone who can reach it
forge events into the SOC.

Read [Secure deployment](docs/deployment/secure-deployment.md) before exposing
anything: it covers collector authentication, [encryption](docs/operations/tls.md), the
API token / passkey gates, the egress policy, and which surfaces still need a reverse
proxy in front of them. Some
capabilities are behind Cargo features, e.g. `--features "semantic loki-compat flight"`;
the optional Loki and Arrow Flight receivers have **different** security properties
from native ingest — see [Known limitations](docs/security/known-limitations.md).

## Documentation

[First run](docs/setup/first-run.md) ·
[Log sources](docs/operations/source-onboarding.md) ·
[Logins](docs/authentication.md) ·
[Backup](docs/backup-design.md) ·
[Commands](docs/cli-reference.md) ·
[Architecture](docs/architecture/overview.md) ·
[Trust model](docs/architecture/trust-model.md) ·
[Deployment](docs/deployment/) ·
[Security & known limitations](docs/security/known-limitations.md) ·
[Alpha status](docs/status/alpha-status.md) ·
[Changes](CHANGELOG.md)

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under a
[CLA](CLA.md), since Garmr is dual-licensed.

## Security

Report vulnerabilities privately through the repository's Security tab — see
[SECURITY.md](SECURITY.md). Never paste secrets or real audit logs into an issue.

## License

Code is **AGPL-3.0-only**; original documentation is **CC-BY-4.0**; vendored
third-party components keep their own licenses
([THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)). Commercial licensing is
available separately from Vetra Automation AB
([details](COMMERCIAL-LICENSING.md)). "Garmr" and its logo are trademarks of Vetra
Automation AB and are not granted by these licenses
([TRADEMARKS.md](TRADEMARKS.md)). This is not legal advice.
