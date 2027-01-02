# Authentication & RBAC

garmr's HTTP surface (query API, web console, admin actions) is gated by logins
resolved to **named principals** with **ordered roles**. This is the
multi-operator access model — the read/act split an enterprise SOC needs.

## When a login is required

As soon as **any** login method is configured, every route requires one, except
`/health`, the login page and the login endpoints themselves. Each of these is
enough on its own:

- a token: `GARMR_API_TOKEN`, `GARMR_ADMIN_TOKEN` or `GARMR_USERS`
- [passkey login](#passkey--webauthn-login-browser)
- [single sign-on](#single-sign-on-oidc). A half-finished configuration counts too:
  garmr logs which variables are missing and stays closed
- a [machine credential](security/api-credentials.md) that has not been revoked

Only a loopback bind with none of them is open, for local `curl`. Do not put a
reverse proxy in front of that: garmr sees the proxy as a local caller. A
non-loopback bind always requires `GARMR_API_TOKEN`, whatever else is configured.

The `/admin/*` routes are served wherever an admin can log in: with an admin token,
passkey login, single sign-on or a `system:admin` credential. Where one can, the
endpoints that spend the model budget (`/api/ask`, `/api/hunt`,
`/api/rules/propose`) require an admin as well.

## Roles

Roles are a total order; a capability check is simply `role >= required`.

| Role | Grants |
|---|---|
| `viewer` | Read-only: query, search, cases/entities/graph, ATT&CK coverage, the UI. |
| `analyst` | Viewer **+** operator actions (acknowledge, silence a noisy rule, notes). |
| `admin` | Analyst **+** governance: approve rules/actions, prune cases, the `/admin` surface. |

## Configuring principals

Secrets come from the **environment**, never `garmr.toml`.

- `GARMR_API_TOKEN` — the primary operator token. Maps to principal `api` /
  **analyst**. Required for any non-loopback bind (fail-closed); a loopback bind
  may run unauthenticated for local `curl`.
- `GARMR_ADMIN_TOKEN` — maps to principal `admin` / **admin**. Needed to register the
  first passkey; [retire it](setup/first-run.md#retiring-the-bootstrap-admin-token)
  once admins have their own. Keep it distinct from `GARMR_API_TOKEN` (sharing the
  value collapses the two tiers — garmr warns at startup).
- `GARMR_USERS` — named per-user tokens, a JSON array:

  ```json
  [
    {"token": "…64+ random bytes…", "user": "alice", "role": "analyst"},
    {"token": "…", "user": "bob",   "role": "viewer"}
  ]
  ```

  Prefer a file: `GARMR_USERS="$(cat /etc/garmr/users.json)"` (0600), so tokens
  don't linger in `ps`/`/proc/<pid>/environ` dumps.

  Env tokens are always **unrestricted** in what data they may read. To confine
  an identity to a subset of event sources, issue a machine credential with a
  `sources` allow-list, or set `sources` on a passkey identity — see
  [per-source data authorization](enterprise/data-authorization.md). A confined
  credential is refused outright on lanes that cannot enforce the restriction,
  rather than being handed unfiltered rows.

At startup garmr logs `query API listening (authenticated, RBAC)`, or
`(localhost, unauthenticated)` when nothing is configured. Check for the first one.

## How a request is authenticated

1. The presented secret is read from `Authorization: Bearer <token>` (API
   clients) or `Basic <base64(user:pass)>` (a browser's native login — the
   password half is the token; the username is ignored).
2. It is resolved against the registry in **constant time** (BLAKE3 digests, no
   byte- or length-timing leak). A miss is `401` with a `Basic` challenge, or a
   redirect to `/login` for a browser when passkeys or single sign-on are configured.
3. On a hit the resolved `Principal {user, role}` is attached to the request.
   `/health` is exempt (unauthenticated liveness, exposes only `ok`).

Every admin action logs **who** authorized it:

```
INFO garmr::api: admin action authorized (token) user=alice role=Admin
```

Pair that with the handler's own action log for a full audit-by-identity trail.

## Passkey / WebAuthn login (browser)

Tokens are fine for machines but weak for humans. Enable **passkey login** and
the operator signs in with a hardware authenticator (YubiKey, platform passkey)
instead of pasting a shared token. It is additive: bearer tokens keep working
for API/MCP/Alloy; the passkey mints a signed, HttpOnly session cookie for the
console. ES256 (P-256) authenticators, pure-Rust crypto (no openssl).

**WebAuthn requires HTTPS + a real hostname** (browsers refuse it over
`http://<ip>`). Either give garmr a certificate for that hostname
([TLS](operations/tls.md)) or put it behind something that has one — e.g. Tailscale:

```sh
tailscale serve --bg http://127.0.0.1:3110      # → https://<host>.ts.net
```

Then set the environment (in `/etc/garmr/garmr.env`) to that exact origin:

```sh
GARMR_WEBAUTHN_RP_ID=pve.example.ts.net          # the hostname (no scheme/port)
GARMR_WEBAUTHN_ORIGIN=https://pve.example.ts.net # defaults to https://<rp_id>
# GARMR_WEBAUTHN_RP_NAME=garmr                       # optional display name
```

Unset `GARMR_WEBAUTHN_RP_ID` → passkey stays off, surface is token-only as
before. Restart garmr; it logs `passkey (WebAuthn) login enabled`.

**Bootstrap (register your key once):** browse to `https://<host>/login`, open
*"Register a new passkey"*, paste `GARMR_ADMIN_TOKEN`, touch your key. From
then on the *"Log in with passkey"* button is all you need; the session key is
generated once and persisted in the state store (survives restarts). Register a
backup key the same way. The session grants the console (incl. the admin surface
— a hardware-verified operator is as strong a human-approval signal as the admin
token). "Log out" clears the session.

A session lasts at most 12 hours and belongs to the key that started it. **Revoking a
key ends its sessions at once**, also when its owner has another key, whose sessions go
on. A changed role or `sources` list applies from the next request. Turning passkey
login or single sign-on off ends the sessions it started.

Flow when passkey is on: an unauthenticated browser hitting the console is
redirected to `/login`; the SPA also bounces to `/login` on a `401` (expired
session). The signature counter is checked to detect a cloned authenticator;
attestation (the key's *model*) is intentionally not verified — you register
your own key over an admin-authenticated channel, so possession is what matters.

## Adding a colleague

A colleague registers their own passkey, in their own browser, without ever seeing the
admin token.

1. An admin opens `/login`, then *"Invite a colleague"*, and picks a user name, a role
   (`viewer` unless you say otherwise) and how long the link works (a day by default, a
   week at most). Log in with your passkey just before, or paste an admin token.
2. Send the link to that person only. It is shown once and it works once. Whoever opens
   it first gets the login, so if they say it was already used, revoke that key.
3. They open it, touch their key, and log in.

The name and the role are fixed by the link, and nothing its holder sends can change
them. garmr stores only a digest of the link's secret, and keeps the secret in the
part of the address that browsers do not send to servers. Creating, withdrawing and
using a link are all in the audit ledger.

Over the API (admin; a browser session must be recent and user-verified):

```sh
curl -s -X POST https://<host>/admin/enrolments \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"user":"anna","role":"analyst","expires_in_hours":24}'

curl -s https://<host>/admin/enrolments -H "Authorization: Bearer $TOKEN"

# withdraw one that has not been used
curl -s -X POST https://<host>/admin/enrolments/revoke \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"id":"enrol_…"}'
```

People who log in through single sign-on need no link.

## Single sign-on (OIDC)

garmr can let an identity provider do the login: Microsoft Entra ID, Keycloak, or any
OpenID Connect provider that signs with RS256 or ES256. It works with or without
passkeys, and like them it needs HTTPS at a real hostname.

```sh
GARMR_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
GARMR_OIDC_CLIENT_ID=<application id>
GARMR_OIDC_CLIENT_SECRET=<client secret>
GARMR_OIDC_REDIRECT_URI=https://<host>/auth/oidc/callback
GARMR_OIDC_ROLE_MAP=garmr-admin=admin,garmr-analyst=analyst,garmr-viewer=viewer
GARMR_OIDC_GROUPS_CLAIM=roles                    # defaults to "groups"
```

The first four are required. `GARMR_OIDC_ROLE_MAP` maps a value in the groups claim to
a role; someone with several gets the highest, and **someone with none cannot log in**.
An entry garmr cannot read is skipped with a warning.

**Entra ID.** Register a web application with the redirect URI above. Define app roles
named as in the map, assign people or groups to them, and set
`GARMR_OIDC_GROUPS_CLAIM=roles`. Prefer app roles over the `groups` claim: that one
holds object ids instead of names, and Entra leaves it out for people in very many
groups, who then cannot log in.

Worth knowing:

- **Names.** People appear as their `preferred_username`, lowercased, and keep the name
  from their first login. If a passkey user, a token user or someone else from the
  provider already has it, a short suffix is added (`anna~3f2a91bc`), so that no one
  inherits another person's cases and approvals.
- **Case assignment.** Someone can be assigned cases once they have logged in, and for
  90 days after their last login.
- **Data access.** They read all sources, within their role. There is no per-source
  restriction for them yet.
- **Sensitive operations need a passkey.** Writing secrets, applying configuration,
  issuing credentials and enrolment links require a login that garmr itself saw a PIN
  or fingerprint for. An SSO admin needs a passkey too, or an admin token.
- **Leavers.** garmr is not told when someone is removed at the provider. Their session
  ends within 12 hours; *log out all sessions* ends it at once.
- **Airgap.** An airgapped install refuses to call an external provider.

## Backward compatibility

A pre-RBAC deployment that set only `GARMR_API_TOKEN` (+ optionally
`GARMR_ADMIN_TOKEN`) keeps working unchanged — those two tokens map to the
synthetic `api`/analyst and `admin`/admin principals. Add `GARMR_USERS` to
introduce named operators without touching the existing tokens.

Sessions from before the release that added enrolment links are not accepted after the
upgrade: everyone logs in once more.

## Related: case retention

Cases accrete in the state store. Prune them (admin-gated) online:

```sh
# dry-run preview (matched count only)
curl -s -X POST http://127.0.0.1:3110/admin/cases/prune \
  -H "Authorization: Bearer $GARMR_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"source":"anomaly","apply":false}'

# apply
… -d '{"older_than_days":30,"state":["closed"],"apply":true}'
```

Filters: `older_than_days`, `opened_after`/`opened_before` (RFC3339),
`state` (repeatable), `rule`, `source`. At least one filter is required (it
never wipes the whole store). Offline (daemon stopped): `garmr cases prune …`.
