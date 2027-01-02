# garmr WebUI — operator guide

## Serving the console

`garmr serve` hosts the built bundle at `/` on the API bind when the UI dir is
configured:

```toml
[ingest]
api_bind = "127.0.0.1:3110"
ui_dir   = "./crates/garmr-webui/dist"   # or set GARMR_UI_DIR
```

Rebuild the bundle with `trunk build --release` (in `crates/garmr-webui`), then
**restart serve** — the server hashes the SPA's inline bootstrap into a strict
`script-src` CSP at startup, so a new bundle needs a restart or the script is
CSP-blocked.

## Deployment shapes the console adapts to

The console reads `GET /api/capabilities` on load and adapts — you do not configure
the UI separately:

- **Air-gapped** (`GARMR_AIRGAP=1`) — the AI/NL surfaces show a *degraded: local
  model only* state; the foot of the rail shows `Air-gapped`. No external request is ever
  made (the CSP is `connect-src 'self'`).
- **No LLM / no key** — the AI surfaces render a labelled disabled/degraded state
  rather than erroring; everything deterministic keeps working.
- **HA follower** (`read_only`) — write affordances are hidden; the foot of the rail says
  that this is a read-only copy.
- **Disabled planes** — app-audit, environment model, cold storage, etc. each render
  a panel naming the exact config switch to enable them.

## Health at a glance

- **Command Center** — the prioritised attention feed + health strip.
- **Data Sources** — per-collector volume, ingest lag, staleness (STALE = > 1 h).
- **System › Health & alerts** — what garmr has found wrong with itself, backups, and
  where alerts go.
- **System › Audit ledger** — whether the ledger is intact, and the figures an auditor
  asks for. (`garmr audit verify` is the offline, fail-closed check.)
- **System › Security** — how this garmr is protected: login, passkeys, the audit
  ledger, the browser's own protections, the air gap, and whether it is a copy.

## Air-gap / no-egress

Nothing in the console calls an external host: all assets are same-origin, the CSP
forbids external `connect-src`/`script-src`, and the optional 3D map is served
same-origin. Safe for air-gapped government, defense and industrial deployments.

## Health and identity

The foot of the rail, on every screen: connection state, `garmr <version>`, HA role,
an `Air-gapped` marker when egress is denied, and who is signed in. In a window of
1000 px or less the rail is a drawer, and a bar at the bottom shows the health line
instead. When a fetch fails, a strip under the top bar names the source and the error.
