# What is logged, and the monitoring report

A source that is connected is not the same as a source that says what you need to know.
A firewall can send a million traffic lines a day and never mention that somebody
changed its configuration. **Data Sources, What is logged** in the console shows which
kinds of security events each system has sent, and when it last did.

## The kinds

They are the ones the Swedish regulation MCFFS 2026:11 (chapter 4, section 21) requires
essential and important entities to log. ISO 27002 (8.15) and the guidance to NIS2 ask
for much the same.

| Kind | Counted when garmr recognises |
|---|---|
| Denied access and failed attempts | a failed login, a locked account, a blocked connection, a refused `sudo` or database statement |
| Access to systems | a successful login, to a host, a cloud service, a VPN or a firewall |
| Use of administrator rights | `sudo`, a root session through `su`, an administrator login or command on a firewall |
| Changed configuration | a configuration change on a firewall, a new service or scheduled task, a cleared log, changed tables in a database |
| Changed permissions and accounts | new accounts, group and role membership, `GRANT`, consent to an application |
| Access to protected data | a named user reading or changing records, from pgAudit or an application's own access log |

An event garmr does not recognise is not counted. **None** therefore means one of three
things: nothing of the kind happened, the system is not set up to log it, or garmr does
not know that system's way of writing it. Provoke one event of the kind (log in with the
wrong password, add a user to a group) and look again.

Hosts that have been silent for more than a day are named. A host counts as silent when
none of its programs has sent anything, so one that rarely logs does not show up here
because of a quiet `sudo`.

## Limits

- Counting starts when garmr does, or when it is upgraded to a version that counts. The
  page says since when.
- What is counted is kept for 400 days, also after the events themselves have expired.
- At most 20,000 combinations of source, program and host are counted. Beyond that the
  page says that some are missing.
- Events that arrive over Arrow Flight are stored but not counted.
- A read replica counts nothing. Ask the server it follows.

It tells you that events arrive. Whether the right ones do, from every system that
matters, is for you to judge: garmr cannot know about a system that has never been
connected.

## ATT&CK coverage

**Intelligence, ATT&CK** uses the same count. A rule whose logs have not arrived in the
last 30 days finds nothing, and is listed under **Rules without logs**. Write
`logs = "product/service"` (or `"firewall"`, `"audit"`) in a correlation rule of your
own so that it can be told apart. Sigma rules say it in their `logsource`. Rules with
logs garmr does not know of are shown as not known.

## The monitoring report

**Write a report over the period** opens a document to print or save as PDF: what is
logged, the cases opened and how long they waited for a person, those decided to be
attacks, reports to authorities with what was sent late, the latest backup, and
garmr's own problems. It is written for a management group or an auditor. That it was
written is recorded in the audit ledger.

```bash
curl -H "Authorization: Bearer $GARMR_API_TOKEN" \
  "https://garmr.example.com/api/log-coverage/document?days=90&format=markdown"
```

The numbers alone are at `/api/log-coverage?days=90`.
