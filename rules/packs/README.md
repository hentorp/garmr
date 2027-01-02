<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: AGPL-3.0-only
-->

# Day-one detection packs

Six packs, loaded automatically at `serve` start (rule loading is recursive):

| Pack | Source family | What it covers |
|---|---|---|
| `linux-auth` | journald or syslog (sshd, sudo, su, PAM, user management) | privilege escalation, account persistence, lockouts |
| `linux-endpoint` | kunai process telemetry | droppers, reverse shells, temp-path execution, tamper, staging |
| `postgres-dba` | pgAudit via `garmr pgaudit-ship` | SQL-to-RCE, privilege grants, credential-table reads, destructive DDL, audit tampering |
| `windows` | Security and System event logs | privileged groups, local accounts, cleared log, suspicious tasks and services |
| `cloud-identity` | Microsoft 365 and Entra ID audit logs | mail forwarding, MFA removal, app consent, admin roles, mailbox access, legacy sign-in |
| `firewall` | FortiGate, Cisco ASA, Palo Alto | administrator access, configuration and logging changes, IPS |

Anything that takes several events to see — brute force, password spray, a wave of
lockouts — is a correlation, in `correlations/`. How to connect each source, and
which of them have only been tested against documented formats, is in
[`docs/operations/source-onboarding.md`](../../docs/operations/source-onboarding.md).

Every rule carries an ATT&CK technique and is proven by
`crates/garmr-detect/tests/end_to_end.rs`: a raw record in `fixtures/detections/`
goes through the same decoder as live traffic and must fire exactly the rules the
case names. A rule without such a case fails the build. Most noisy rules also have a
case that must fire nothing.

A rule at `low` or `medium` must not fire on what your own users do on an ordinary
day. If one does, that is a bug in the rule: please report it with the line that
triggered it. Guessing from the internet is another matter: anything exposed there
is attacked daily, and the SSH and VPN rules will say so.

## Licensing

Every rule in these packs is **original, garmr-authored work** under the
repository's AGPL-3.0-only license. Nothing here is copied or derived from
SigmaHQ or any other rule corpus — deliberately, so the packs carry no
third-party license obligations.

When you import community rules with `garmr rules import`, you take on the
source corpus's license yourself (SigmaHQ rules are under the Detection Rule
License; the import preserves rule text verbatim with a provenance header, so
attribution survives). A future vendored community pack would ship
`LICENSES/LicenseRef-DRL-1.1.txt` and per-file attribution; these packs need
neither.

## Tuning

Each rule lists its expected false-positive sources. Do not edit the pack for them:

- For something you expect from one address, such as a weekly scan, note it as **known
  activity** on the case. New cases still open, and come last in the suggested order.
- For a rule nobody should be told about for a while, **silence** it, for a week at most.
  Cases still open.

Both are in the audit ledger. Rules you disagree with can be deleted; they return on
upgrade only if you copy the pack again.
