<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: AGPL-3.0-only
-->

# Encrypted transport (TLS)

garmr encrypts its own listeners: the web console and API, the native ingest
endpoint, and syslog over TLS. Nothing else needs to be installed in front of it.

Use this whenever a log crosses a network. Security logs name users, addresses and
systems, and a collector's token travels with them. For Swedish operators under the
Cybersecurity Act, MCFFS 2026:11 chapter 4 section 25 requires security logs to be
encrypted in transit.

Without a `[tls]` section garmr speaks plain HTTP, as it always has. It then says so
in one warning at startup if ingest or syslog listens on anything but loopback.

## Turn it on

```toml
[tls]
cert_file = "/etc/garmr/tls/server.pem"   # the certificate, then its intermediates
key_file  = "/etc/garmr/tls/server.key"   # PEM, not encrypted with a passphrase
# client_ca_file = "/etc/garmr/tls/senders-ca.pem"
# api = true

[ingest]
api_bind        = "0.0.0.0:3110"          # console and API: https
ingest_bind     = "0.0.0.0:3100"          # POST /ingest/v1/events: https
syslog_tls_bind = "0.0.0.0:6514"          # syslog over TLS (RFC 5425)
syslog_allow    = ["10.20.0.0/24"]        # who may send syslog
```

The service user must be able to read the key, and no other user should:

```bash
chown root:garmr /etc/garmr/tls/server.key
chmod 0640       /etc/garmr/tls/server.key
```

garmr warns if the key is readable by everyone.

Every listener above changes from `http` to `https` at once. Point collectors,
Prometheus (`scheme: https`) and bookmarks at the new address in the same change.

| Listener | Setting | TLS | Client certificate |
|---|---|---|---|
| Console and API | `ingest.api_bind` | yes, unless `tls.api = false` | never asked for |
| Native ingest | `ingest.ingest_bind` | yes | required with `client_ca_file` |
| Syslog over TLS | `ingest.syslog_tls_bind` | always | required with `client_ca_file` |
| Syslog | `ingest.syslog_bind` | **never** | no |
| Loki push (optional build) | `ingest.loki_bind` | **no** | no |
| Arrow Flight (optional build) | `ingest.flight_bind` | **no** | no |

The last three stay in clear text. Leave them off, or bind them to loopback and put a
TLS-terminating proxy in front.

TLS 1.2 and 1.3 are accepted.

### If a proxy already terminates TLS

Keep the API on loopback and out of TLS while the log listeners use it:

```toml
[tls]
cert_file = "/etc/garmr/tls/server.pem"
key_file  = "/etc/garmr/tls/server.key"
api = false

[ingest]
api_bind = "127.0.0.1:3110"
```

garmr trusts a loopback bind when no token is configured, so set `GARMR_API_TOKEN` or
passkeys; otherwise everyone who reaches the proxy is let in.

## Client certificates

With `client_ca_file` set, native ingest and syslog over TLS refuse a sender that has
no certificate from one of the CAs in that file. This is the only real authentication
syslog has: the protocol carries no credential.

Any certificate from that CA is accepted, and its name is not compared with the host
in the log. Use a CA that issues certificates to log senders only, not the company's
general one. There is no revocation check. To shut a sender out, remove its CA or
issue from a new one.

Collector tokens are still required on native ingest as they are without this.

## Renewal

garmr looks at the files every 30 seconds and takes a new certificate into use without
a restart. Connections that are already open keep the old one until they close. Files
replaced by a symlink, as certbot and Kubernetes do, are noticed too.

If the new files are wrong, for example when the certificate has been written but the
key has not, garmr keeps serving the previous certificate, logs
`TLS certificate reload failed`, and tries again at the next change.

Two weeks before the certificate expires garmr says so in the console and on every
notification channel, and again when it has expired.

At **startup** the same problems stop garmr with a message that names the file. It
never falls back to plain HTTP.

## The `garmr` commands on the server

Commands such as `garmr cases` and `garmr silence` talk to the running service. They
read the same `[tls]` section and accept exactly the certificate in `cert_file`, so
they work whatever name or CA it has.

`garmr pgaudit-ship` and `garmr-mcp` run on other machines. They trust the public CAs
that are built in. For a certificate from your own CA, give them that CA:

```bash
GARMR_CA_FILE=/etc/garmr/tls/ca.pem
```

They cannot present a client certificate. With `client_ca_file` set, ship pgAudit logs
through a collector that can, such as Vector.

## Senders

### Vector

```toml
[sinks.garmr]
type = "http"
inputs = ["shaped_events"]
uri = "https://siem.example.com:3100/ingest/v1/events"
method = "post"
encoding.codec = "json"
healthcheck.enabled = false                 # the endpoint only takes POST

[sinks.garmr.auth]
strategy = "bearer"
token = "${GARMR_COLLECTOR_TOKEN}"

[sinks.garmr.tls]
ca_file = "/etc/vector/garmr-ca.pem"        # not needed for a public CA
# Only with client_ca_file on the garmr side:
# crt_file = "/etc/vector/client.pem"
# key_file = "/etc/vector/client.key"

[sinks.garmr.batch]
max_events = 500
```

Leave `verify_certificate` and `verify_hostname` alone. Turned off, the log is
encrypted to whoever answers. [Vector's http sink
reference](https://vector.dev/docs/reference/configuration/sinks/http/) lists the rest.

### rsyslog

Needs the package with the OpenSSL driver (`rsyslog-openssl` on Debian and Ubuntu).
On Ubuntu, AppArmor lets rsyslog read certificates under `/etc/rsyslog.d` but not in
arbitrary places.

```
global(
    DefaultNetstreamDriverCAFile="/etc/rsyslog.d/garmr-ca.pem"
    # Only with client_ca_file on the garmr side:
    # DefaultNetstreamDriverCertFile="/etc/rsyslog.d/client.pem"
    # DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/client.key"
)

action(
    type="omfwd"
    target="siem.example.com"
    port="6514"
    protocol="tcp"
    TCP_Framing="octet-counted"
    template="RSYSLOG_SyslogProtocol23Format"
    StreamDriver="ossl"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="siem.example.com"
    action.resumeRetryCount="-1"
    queue.type="LinkedList"
    queue.filename="garmr"
    queue.saveOnShutdown="on"
)
```

`StreamDriverMode="1"` is what turns encryption on. With `0`, the default, the same
block sends clear text to a port that refuses it. The
[omfwd reference](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html) has
the details.

### FortiGate

1. Import the CA that signed garmr's certificate under **System > Certificates** as a
   CA certificate. The firewall checks garmr's certificate against it.
2. In the CLI:

```
config log syslogd setting
    set status enable
    set server "siem.example.com"
    set mode reliable
    set port 6514
    set enc-algorithm high
    set format default
end
```

`format default` is the one garmr reads users, addresses and outcomes from.
`mode reliable` is syslog over TCP (RFC 6587), and `enc-algorithm` is off by default,
so both lines are needed. Add `set certificate "<name>"` only if garmr has
`client_ca_file` set. Check the
[CLI reference](https://docs.fortinet.com/document/fortigate/7.4.4/cli-reference/141516630/config-log-syslogd-setting)
for your FortiOS version.

These three are written from the vendors' documentation and have not been run against
garmr in our own test suite. Confirm with the test below.

## Check that it works

```bash
# Console and API. Expect "ok".
curl --cacert ca.pem https://siem.example.com:3110/health

# Syslog. Expect the certificate chain and "Verify return code: 0 (ok)".
openssl s_client -connect siem.example.com:6514 -CAfile ca.pem </dev/null
```

Then look for the sender in the console, or in `garmr_syslog_received_total` and
`garmr_syslog_connections_closed_total` ([metrics](metrics.md)).

| What you see | Cause |
|---|---|
| garmr does not start, and names a file | that file is missing, unreadable, or the key belongs to another certificate |
| `connections_closed_total{reason="tls_handshake"}` rises | the sender does not trust the CA, has no client certificate, or speaks plain TCP to the TLS port |
| `{reason="not_allowed"}` rises | the sender's address is not in `ingest.syslog_allow` |
| `{reason="too_many_connections"}` rises | raise `ingest.syslog_max_connections`; one address may hold half of them |
| `{reason="framing"}` rises | the sender announced a message length that cannot be right, so garmr could not find the next message and closed the connection |
| `curl: Received HTTP/0.9` or an empty reply | `http://` was used against a TLS listener |

## Syslog without TLS

Some equipment can do nothing else. Keep it on a network segment of its own, turn on
`ingest.syslog_bind` and list the devices in `ingest.syslog_allow`. Better is a small
relay (rsyslog or Vector) on that segment that sends onwards with TLS. An address list
stops a mistake and a casual forger. It does not stop someone on the segment from
forging a UDP source address.

## Why garmr sends no HSTS header

`Strict-Transport-Security` applies to a whole host name and every port on it, for as
long as the browser remembers. On a server that also runs something else over plain
HTTP, garmr would break that; and after a certificate problem nobody could click past
the warning to reach the console. The session cookie is only ever sent over HTTPS, and
a TLS listener does not answer plain HTTP, so there is little left for the header to
protect. Set it in your proxy if your policy asks for it.
