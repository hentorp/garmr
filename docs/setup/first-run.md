# First-run setup

garmr's setup state is **explicit** — computed live from the running system, never
inferred from an empty event store — so a fresh airgapped install with no data yet
is not mislabelled "misconfigured". System → Setup shows the checklist.

## Make an installation

```bash
garmr init --dir /srv/garmr --organization "Example Water AB" --ui /opt/garmr/ui
```

This writes everything a new installation needs into one directory, and changes nothing
that exists: it refuses a directory with anything in it.

| File | What it is |
|---|---|
| `garmr.toml` | The configuration. Short; every setting there is stands in `garmr.example.toml` |
| `garmr.env` | The secrets, readable by the owner only: `GARMR_API_TOKEN` and `GARMR_ADMIN_TOKEN`, both new |
| `garmr.service` | A hardened systemd unit with this installation's paths and user |
| `rules/`, `correlations/`, `policies/` | The detection content of this version |
| `data/` | Events, cases, the audit ledger, and the backups until you move them |

It also makes a token for the first log source and prints it, once.

The choices it makes are the cautious ones, and each is a line in `garmr.toml` or
`garmr.env`: it answers on this machine only, needs a login, uses no language model,
fetches no lists of bad addresses, seals events older than 90 days into archives
without deleting any, and takes a [backup](../backup-design.md) every day and keeps
three. They lie on the same disk until you move them: set `dir` under `[backup]`.

Use `--ingest 0.0.0.0:3100` to take logs from other machines, and turn on
[encryption](../operations/tls.md) at the same time.

After an upgrade the rules in `rules/` are still the ones you were given. Run
`garmr init` into an empty directory with the new version and compare.

## The Setup checklist

Each of 12 steps reports `complete` / `incomplete` / `failed` / `info` / `optional`.
Only required steps that aren't complete hold back overall readiness.

| Step | What it checks |
|------|----------------|
| How garmr runs | Cut off from the internet, with a model on your own network, or with one outside it, and what that means for your data. |
| Storage | The warehouse, the state database and the search index exist, and garmr can write to its state directory. |
| An administrator | An admin can log in (env token, an Admin passkey, or an SSO group mapped to `admin`). |
| Two passkeys | At least one — **ideally two** — admin passkeys (so a lost key isn't a lockout). |
| A way back in | Local break-glass is available (`garmr recover issue-admin`) — verify it once. |
| Language model | A model is chosen and its key is set (one on your own network needs none). |
| Contact with the model | An external model under air gap is flagged, since garmr will not use it. |
| Events | At least one source active in the last 24h (empty is informational, never a failure). |
| Detection and audit ledger | The audit ledger is on and there is at least one rule or correlation; whether application audit is on. |
| Alerts | Email, Matrix or a webhook is set up (optional; knows about the air gap). |
| Backups | Backups are taken on a schedule, and the latest one worked. |
| Self-test | Run `garmr selftest` on the host (offline). |

The Setup view is admin-gated (it reports secret presence + posture). On first run
you hold the bootstrap admin token (`GARMR_ADMIN_TOKEN`) or an admin passkey.

## Recommended first-run order

1. **Provision the master secret key** (`/etc/garmr/secret.key`, `0400`) so the
   sealed store works — see [secret storage](../security/secret-storage.md).
2. **Log in with the admin token** (`GARMR_ADMIN_TOKEN`) that `garmr init` made, or set
   one out of band.
3. **Register ≥2 admin passkeys** on the login page (System → Access).
4. **Verify recovery** once — [break-glass recovery](../security/recovery.md).
5. **Configure the LLM** (System → Access → set the key; System → Language
   model → Test the model) — the Test runs a real round-trip.
6. **Point data sources** at the native `/ingest/v1/events` receiver (or import
   offline), and confirm ingest health.
7. **Review detection & audit**, then the [Configuration Center](../operations/configuration.md)
   for anything else.

8. **Invite your colleagues** — create an enrolment link for each of them on the
   login page, so that nobody else ever needs the admin token. See
   [adding a colleague](../authentication.md#adding-a-colleague).

## Retiring the bootstrap admin token

Once two admin passkeys and recovery are verified, remove `GARMR_ADMIN_TOKEN` from
`/etc/garmr/garmr.env` and restart garmr.

- **Admins lose nothing.** The admin surface is served wherever an admin can log in,
  by any method, and a passkey session with the `admin` role passes the same checks
  as the token did. The rest of the API keeps requiring a login.
- **The CLI does.** While the daemon runs, `garmr` commands talk to it with the token
  in `GARMR_ADMIN_TOKEN`. Issue a [machine credential](../security/api-credentials.md)
  with the `system:admin` scope and an expiry, and set that in the environment of the
  shell that runs the command, not in the daemon's.
- **Keep one way back.** With no token and no working passkey, only
  [break-glass recovery](../security/recovery.md) on the host gets you in again.

## Related

- [Configuration](../operations/configuration.md)
- [Break-glass recovery](../security/recovery.md)
- [Secret storage](../security/secret-storage.md)
