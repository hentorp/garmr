<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: CC-BY-4.0
-->

# Secure deployment

garmr is **alpha** and hardened for a **trusted, isolated** single-operator
setting. This page is the checklist for tightening a deployment as far as the
current code allows. It must be read with
[../security/known-limitations.md](../security/known-limitations.md), which lists
the surfaces that are **not** yet hardened — some hardening has to happen at a
reverse proxy / firewall, not inside garmr.

> **Do not** expose garmr's ingest, Loki, or Flight endpoints, or its API, to an
> untrusted network. Do not rely on garmr as the sole security control for a
> production estate without your own security review.

## Network posture (do this first)

garmr's listeners have **different** defaults and guarantees. Know which is which:

| Listener | Config key | Default | Fails closed off-loopback? | Per-request auth |
|---|---|---|---|---|
| Query / console API | `ingest.api_bind` | `127.0.0.1:3110` | **Yes** (`GARMR_API_TOKEN`) | Token / passkey |
| Native ingest | `ingest.ingest_bind` | `0.0.0.0:3100` | **Yes** (`GARMR_COLLECTORS`) | Collector bearer token |
| Loki-compat push | `ingest.loki_bind` | `0.0.0.0:3100` | **Yes** (`GARMR_COLLECTORS`) | Collector bearer token |
| Arrow Flight | `ingest.flight_bind` | disabled | **Yes** (`GARMR_COLLECTORS`) | Collector bearer token |
| Syslog | `ingest.syslog_bind` | disabled | **No**, it warns | **None**; `ingest.syslog_allow` lists the senders |
| Syslog over TLS | `ingest.syslog_tls_bind` | disabled | **No**, it warns | Client certificate with `tls.client_ca_file` |

- **Native, Loki-compat and Arrow Flight ingest fail closed.** `serve` refuses to
  start when any of them binds a non-loopback address with no collectors configured. So a default
  `serve` on a routable host will not start until you set `GARMR_COLLECTORS` or
  move `ingest_bind` to loopback. Do **not** reach for the
  `GARMR_INGEST_ALLOW_UNAUTH=1` development override to get past this.
- **Native ingest enforces its own request limits** — 8 MiB body, 50 000 events
  per request, 256 KiB per message, 64 KiB per field value — and rejects an
  over-limit batch wholesale. It does **not** rate-limit request *frequency*.
- **The Loki-compat endpoint has no size limits of its own** and no
  delivery-sequence tracking. If you enable `loki-compat`, enforce size limits at a
  proxy. Prefer the native endpoint.
- **Syslog is the weak surface.** The protocol has no authentication, and garmr warns
  about a non-loopback `syslog_bind` but does not refuse it. List the devices in
  `ingest.syslog_allow` and keep them on a segment of their own, or use syslog over TLS
  with client certificates.
- **Turn on TLS.** With a [`[tls]` section](../operations/tls.md) the console and API,
  native ingest and syslog over TLS are encrypted. Without one they speak plain HTTP, and
  collector bearer tokens travel in plain text. Loki-compat and Arrow Flight have no TLS:
  put a proxy in front, or a private encrypted network (WireGuard / Tailscale).
- **The API/console fails closed off-loopback.** Binding `api_bind` to a
  non-loopback address requires `GARMR_API_TOKEN`, or `serve` refuses to start.
  Give it a certificate with `[tls]`, or keep it on loopback behind an SSH tunnel or a
  hostname-fronted TLS proxy. Passkeys need HTTPS at a hostname either way.
- **Rate-limit two DoS-prone paths** at a proxy: `/api/audit/status` and
  `/api/audit/verify` (an admin sets off a full ledger re-verification per request,
  unlimited in frequency), and
  `/auth/passkey/login/finish` (a public path; anonymous failure auditing is now
  coalesced, but signature-verification CPU and successful-login ledger writes are
  not rate-limited). See
  [../security/known-limitations.md](../security/known-limitations.md).

## Authentication and RBAC

garmr's HTTP surface is gated by bearer tokens resolved to **named principals** with
**ordered roles** (`viewer < analyst < admin`); a capability check is `role >=
required`. Secrets come from the **environment**, never `garmr.toml`.

- `GARMR_API_TOKEN` — the primary operator token (principal `api` / analyst).
  **Required for any non-loopback API bind** (fail-closed).
- `GARMR_ADMIN_TOKEN` — principal `admin` / admin; enables the `/admin/*` surface.
  Keep it **distinct** from `GARMR_API_TOKEN` (sharing the value collapses the two
  tiers; garmr warns). Note that if an API token is set without a distinct admin
  token, the LLM-spend endpoints are reachable by any API-token holder.
- `GARMR_USERS` — named per-user tokens as a JSON array of `{token, user, role}`.
  Prefer a file: `GARMR_USERS="$(cat /etc/garmr/users.json)"` at `0600`, so tokens
  don't linger in `ps` / `/proc/<pid>/environ`.

Tokens are resolved in constant time (BLAKE3 digests). `/health` is the only
unauthenticated endpoint (liveness only).

### Passkey / WebAuthn login (recommended for humans)

Tokens are fine for machines but weak for humans. Passkey login lets an operator
sign in with a hardware authenticator; it mints a signed, HttpOnly session cookie.
It is additive — bearer tokens keep working for API/MCP.

WebAuthn **requires HTTPS + a real hostname** (browsers refuse it over
`http://<ip>`). Give garmr a certificate for that hostname
([TLS](../operations/tls.md)) or put a TLS proxy in front, then set:

```sh
GARMR_WEBAUTHN_RP_ID=garmr-node.example.internal            # hostname, no scheme/port
GARMR_WEBAUTHN_ORIGIN=https://garmr-node.example.internal   # defaults to https://<rp_id>
# GARMR_WEBAUTHN_RP_NAME=garmr                               # optional display name
```

Bootstrap once: browse to `/login`, "Register a new passkey", paste
`GARMR_ADMIN_TOKEN`, touch your key. **Register at least two** admin passkeys so a
lost key is not a lockout. Unset `GARMR_WEBAUTHN_RP_ID` to keep passkeys off
(token-only). Colleagues register their own through a
[one-time link](../authentication.md#adding-a-colleague), or log in with
[single sign-on](../authentication.md#single-sign-on-oidc).

## Secrets

Secrets resolve at startup in this precedence:

1. **Environment variable** (`GARMR_*` / `ANTHROPIC_API_KEY`) — always wins;
   out-of-band; garmr never manages it.
2. **systemd credential** — if the unit declares `LoadCredential=<NAME>:…`.
3. **Sealed store** — the console-managed encrypted store
   (`<state-dir>/secrets.sealed`, ChaCha20-Poly1305 AEAD, per-entry nonce, name
   bound as AAD, written `0600`).

The sealed store is unlocked by a **master key held separately**:
`GARMR_SECRET_KEY` (base64 32 bytes) or `GARMR_SECRET_KEY_FILE` (default
`/etc/garmr/secret.key`, `0400`). **Back the master key up separately from the data
backup**, or sealed secrets become unrecoverable. The console's secret UI is
strictly write-only: it never returns a stored value, only a keyed fingerprint;
setting a secret requires admin + a recent user-verified passkey (step-up) + audit.

> Note: `GARMR_SIGN_KEY` is **not** a daemon setting — it is the minisign key path
> used by the release script (see [../development/release-process.md](../development/release-process.md)).
> The in-binary signing key is the audit ledger's ed25519 key (`[audit] key_path`),
> which also signs backups and bundles.

## Collector authentication (source binding)

Set `GARMR_COLLECTORS` (a JSON array in the daemon environment, never in config or
logs) to require a per-collector bearer token on the native endpoint:

```jsonc
// GARMR_COLLECTORS
[{ "id": "pg-collector", "token": "…", "sources": ["postgres-audit"] }]
```

Each accepted event is stamped with the trusted collector `id` (a collector may
only assert its bound `sources`), and the environment learner keys anti-poisoning on
that id — so one compromised collector can forge only its own single source.
**Configure collectors before enabling `environment.learn`** (binding governs future
learning only). Collectors can also add `X-Garmr-Seq` / `X-Garmr-Epoch` headers so
garmr flags delivery gaps (`garmr ingest-health`).

## Keeping sensitive data local

- For a PII / register deployment, set the model-routing floor
  `default_classification = "confidential"` under `[route.router]`. Free-text PII in
  a message body is **not** auto-classified; the floor fail-closes the ask / hunt /
  rule surfaces off external models.
- Or run fully offline: `GARMR_AIRGAP=1` denies every external egress class and
  **overrides** any `[route.egress]` allowlist. See [airgap.md](airgap.md).
- Restrict who may query the audit stream (RBAC), and set a retention window on it —
  the audit is itself sensitive (it reveals who was investigated).

## Break-glass recovery

If you lose your admin passkey and hold no admin bearer token, regain admin from the
**host** (the ultimate root of trust) — there is deliberately **no
network-reachable recovery**:

```sh
systemctl stop garmr                                   # state DB is single-writer
garmr recover issue-admin --label emergency --hours 12
systemctl start garmr
```

It mints a short-lived (default 12h) admin credential, printed once, and records a
`recovery.admin_issued` entry to the audit ledger **before** the credential is
saved (fail-closed). Use it to log in, register a fresh passkey, and revoke the
recovery credential. See [../security/recovery.md](../security/recovery.md).

## Hardening checklist

1. `GARMR_COLLECTORS` configured for native, Loki and Flight ingest (the daemon
   enforces this on a non-loopback bind); `[tls]` configured, or a proxy that terminates
   TLS; `ingest.syslog_allow` set; Loki / Flight / plain syslog off untrusted networks.
2. `GARMR_API_TOKEN` set (and a distinct `GARMR_ADMIN_TOKEN`); named `GARMR_USERS`.
3. Passkeys registered (≥ 2 admin keys); recovery verified once.
4. `GARMR_COLLECTORS` configured **before** `environment.learn`.
5. Master secret key provisioned (`/etc/garmr/secret.key`, `0400`) and backed up
   separately.
6. Classification floor set for PII, or `GARMR_AIRGAP=1`.
7. Rate-limit audit-status/verify and passkey-login at the proxy.
8. Backups [scheduled](../backup-design.md) and on another disk, treated as
   confidential, and verified with an out-of-band key.
9. Your own security review — this list is not exhaustive.
