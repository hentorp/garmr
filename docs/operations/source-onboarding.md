<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: AGPL-3.0-only
-->

# Onboarding a new log source

Everything arrives at one endpoint:

```
POST /ingest/v1/events?format=<format>
Authorization: Bearer <collector token>
```

`format` says what the body is. Leave it out for garmr's own event shape. A wrong
name is refused with 400; it is never stored as something else.

Mint a token per source, bound to what it may send. A firewall's token then cannot
write mail audit records:

```sh
garmr collector add fw --sources fortigate
```

The bound name is the event's `source`, which is the format name. PostgreSQL is the
exception: `garmr pgaudit-ship` sends `postgres-csvlog`, while raw rows posted with
`?format=postgres-csvlog` become `pgaudit` and `postgres`.

The syslog listener has no tokens: whoever reaches the port can write to it, so
restrict it to your devices in the host's firewall.

Turn on [TLS](tls.md) for anything that crosses a network you do not control. Without
it, the ingest port speaks plain HTTP and the syslog listener plain TCP.

When a source is connected, look at [What is logged](log-coverage.md): it shows which
kinds of security events the source has sent, which is rarely all of them.

## What works, and how it was tested

| Source | Connect with | `format` | Tested against |
|---|---|---|---|
| Linux (sshd, sudo, su, PAM) | syslog listener, or [Vector](../../deploy/vector/pve-host.toml) | none | log lines as Debian, Ubuntu and RHEL write them |
| PostgreSQL + pgAudit | [`garmr pgaudit-ship`](../packaging/pgaudit-collector.md) | none (or `postgres-csvlog`, `postgres-jsonlog`) | csvlog and jsonlog rows |
| Windows / Active Directory | [Fluent Bit](../../deploy/windows/fluent-bit.conf), [Winlogbeat via Vector](../../deploy/vector/winlogbeat-to-garmr.toml), NXLog | `windows` | **documented formats only** |
| Microsoft 365 | [`scripts/garmr-m365-pull.py`](../../scripts/garmr-m365-pull.py) | `m365` | **documented formats only** |
| Entra ID | the same script, and [Event Hub via Vector](../../deploy/vector/entra-to-garmr.toml) | `entra` | **documented formats only** |
| FortiGate | syslog listener | `fortigate`, `syslog` | **documented formats only** |
| Cisco ASA | syslog listener | `cisco-asa`, `syslog` | **documented formats only** |
| Palo Alto | syslog listener, CEF log format | `cef`, `syslog` | **documented formats only** |
| Anything that sends CEF | syslog listener | `cef`, `syslog` | the CEF specification |
| AWS CloudTrail, Okta, others | a pipeline that maps to OCSF | `ocsf` | one fixture each |

**"Documented formats only" means exactly that.** The parsers and rules were written
from the vendors' published references, and no real tenant, domain controller or
firewall has been connected. The agent configurations have not been run. Versions
differ, so when you connect such a source, provoke one event of each kind you care
about and check that it arrives with a `user`, a `src_ip` and an `outcome`. If
something is missing, the whole original record is in `message`: that is what to
send us.

Every row's sample records are in `fixtures/detections/`, and
`crates/garmr-detect/tests/end_to_end.rs` runs each of them through the decoder and
the rule engine.

## Linux

With rsyslog, one line in `/etc/rsyslog.d/garmr.conf` on each host is enough:

```
auth,authpriv.* @@garmr.example.internal:5514;RSYSLOG_SyslogProtocol23Format
```

That covers the `linux-auth` rules and the SSH correlations. It is plain TCP; across
a network you do not control, use [syslog over TLS](tls.md).

The `service` of an event is the program that logged it. OpenSSH 9.8 and later logs
as `sshd-session`, and Debian's unit is called `ssh`; garmr stores all of them as
`sshd`. If you ship journald through a pipeline of your own, take the service from
`SYSLOG_IDENTIFIER`, not from the systemd unit: `sudo`, `su` and `usermod` run inside
the caller's session scope, and no rule can recognise them there.

The `off_hours_privilege` rule works in UTC until you set `tz_offset` in
`correlations/off-hours-privilege.toml`.

## Windows and Active Directory

Collect the **Security** and **System** channels from the domain controllers first,
then from servers. Most of what the rules need is on the domain controllers.

Windows does not log all of it by default. Turn on these audit subcategories by
group policy (Advanced Audit Policy Configuration):

| Subcategory | Gives | Used for |
|---|---|---|
| Logon | 4624, 4625 | password guessing and spraying |
| Kerberos Authentication Service | 4771 | the same, seen on a domain controller |
| User Account Management | 4720, 4740 | new local accounts, lockouts |
| Security Group Management | 4728, 4732, 4756 | additions to privileged groups |
| Other Object Access Events | 4698 | scheduled tasks |

1102 (log cleared) and 7045 (service installed) are always logged.

- **Fluent Bit** needs `Event_Data_As_Map true`. Without it the values of an event
  arrive as a list without names, and garmr does not guess which is which.
- **NXLog** works with `im_msvistalog`, `to_json()` and `om_http` to
  `/ingest/v1/events?format=windows`. Whether batching is available depends on the
  edition; garmr takes one record, an array, or one record per line.
- 4776 (NTLM) names the workstation but no address, so guessing over NTLM is seen
  only if the targeted servers send their own 4625.
- There is deliberately no rule for 4672 (administrator logon): it fires on every
  service start and every administrator's every logon.
- Sysmon events are stored with their fields, but no shipped rule uses them.

## Microsoft 365 and Entra ID

Microsoft does not push this log. `scripts/garmr-m365-pull.py` fetches it: sign-ins,
directory changes and Exchange administration, all from one API.

1. Turn on auditing in Microsoft Purview, if it is off.
2. Register an application in Entra ID. Give it the **application** permission
   `ActivityFeed.Read` on *Office 365 Management APIs*, grant admin consent, and
   create a client secret.
3. Run the script from a timer every five minutes, with these set:
   `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET`, `GARMR_URL`,
   `GARMR_COLLECTOR_TOKEN` (`garmr collector add m365 --sources m365`).

The first records can take up to 12 hours to appear, and later ones are commonly
minutes to hours behind the event. The script remembers how far it got, and catches
up after an outage of up to seven days, which is how long Microsoft keeps the
content.

The audit log does not say which protocol a sign-in used. To find accounts that
still sign in over IMAP or POP, also stream **SignInLogs** from Entra ID through an
Event Hub. Do not stream AuditLogs as well: every directory change would then be
stored and reported twice.

Known gap: when a rule is made in Outlook for Windows, Exchange logs
`UpdateInboxRules` with a shape Microsoft does not document. garmr stores it but
does not read where it forwards to, so no forwarding rule fires on it. Rules made in
Outlook on the web or in PowerShell are covered.

## Firewalls

Point the device's syslog at garmr's listener (`ingest.syslog_bind`). FortiGate, ASA
and CEF messages are recognised by their own header, so several devices can share
the port.

- **FortiGate**: `config log syslogd setting`, `set format default`. Administrator
  logins, configuration changes, IPS and VPN logs are read. `set format cef` works
  too.
- **Cisco ASA**: `logging trap informational` and `logging host`. Add
  `logging timestamp`. An ASA writes user names it does not know as `*****`, and
  garmr then leaves `user` empty; `no logging hide username` shows them.
- **Palo Alto**: use the CEF custom log formats from Palo Alto's own guide for
  Config, Threat and GlobalProtect. Administrator logins are in the System log as
  free text and are **not** read, so the two administrator-login rules do not cover
  PAN-OS.

Session logs are stored and searchable but fire no rules, and a busy firewall sends
millions. Forward them only if you want them for investigations.

## Anything else: map it to OCSF

garmr does not ship a parser for every product, and deliberately so. A parser is
only worth having where someone keeps it current. For the rest, **anything a
pipeline can shape into [OCSF](https://ocsf.io) is ingestible**: the mapping lives in
your collector's configuration, where you can change it without rebuilding garmr.

Two worked examples, an AWS API audit and an identity provider:

- [`deploy/vector/cloudtrail-to-ocsf.toml`](../../deploy/vector/cloudtrail-to-ocsf.toml)
- [`deploy/vector/okta-to-ocsf.toml`](../../deploy/vector/okta-to-ocsf.toml)

To add your own:

1. **Map these first**: `time`, `actor.user.name`, `src_endpoint.ip`,
   `metadata.product.name` (which becomes the event's `service`, so rules and the
   ingest-health view can tell your sources apart), `api.operation` or
   `activity_name` (the `action`), `status` and `severity`.
2. **Set `severity` honestly.** It is a triage input, not decoration: a failed
   authentication arriving as `Informational` is how a real signal gets buried.
3. **Keep the provider-specific remainder** under `unmapped`. garmr keeps it as
   `unmapped.<name>` fields, which rules can use.
4. **Validate offline**: `garmr replay --format ocsf your-sample.json` uses the same
   adapter as the endpoint.
5. **Add the sample as a case** in `fixtures/detections/`, naming the rule it must
   fire. A mapping that parses but yields an event with no actor passes a naive
   check and is useless in an investigation.

A source whose meaning OCSF cannot express is a case for a native adapter
(`crates/garmr-ingest/src/sources/`) rather than a lossy mapping, because what is
lost in translation is invisible afterwards.

## If nothing arrives

- **Vector drops what garmr refuses.** It retries 5xx, 408 and 429, and discards the
  batch on any other error: 400 (wrong `format`, or a body over 8 MiB), 401 (token)
  and 403 (token not bound to this source). Look in Vector's own log.
- **Rules never fire although events arrive**: look at one event. If `user` and
  `src_ip` are empty, the record was not understood; compare it with the fixtures.

## Logs that come late

A source that could not reach garmr for a while sends what it kept when it can, if it has
a buffer. Give it one: a day is enough for most. The detection rules look at every event
whenever it comes. The correlation rules, which look at what happened within half an hour
or so, are run again over the time the late events are from, up to seven days back. The
case is then dated when it happened and not when it was found.
