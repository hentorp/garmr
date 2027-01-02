<!--
SPDX-FileCopyrightText: 2026 Vetra Automation AB
SPDX-License-Identifier: AGPL-3.0-only
-->

# Reporting an incident to an authority

Some incidents have to be reported, and the first deadline is a day away when you find
out. garmr keeps the deadlines, asks what the authority asks, offers what it has seen
as a start for the answers, and writes the document. **It does not decide whether you
have to report, and it sends nothing.**

## What is built in

| Duty | Deadlines garmr keeps |
|---|---|
| Sweden: Cybersecurity Act (2025:1506), MCFFS 2026:8 chapter 2 | early warning within 24 hours, notification within 72 hours, final report within a month of the notification, status report if asked for |
| NIS2 directive, article 23 | the same stages in the directive's own words, for countries without a template here |
| GDPR, article 33 | notification of a personal data breach within 72 hours |

The labels are a working translation. The law is what applies: read it, and the
authority's own guidance, which the report links to. In Sweden some actors have shorter
deadlines: government agencies under MCFFS 2026:7, and providers of trust services. The
report says so, and does not know which you are.

## How it goes

1. Open the investigation and choose **This incident must be reported to an authority**.
   Pick the duty and say when the clock started. That is when somebody here understood
   that the incident has to be reported, which is often earlier than now.
2. Answer the questions of the stage that is next. Under a question stands what garmr has
   seen that bears on it. *Start from this* copies it into the answer, for you to change.
3. Save, and **open the document**. Print it, or copy from it into the authority's form.
   Questions without an answer say so in red.
4. Send it the way the authority wants it, and choose **I have sent it**, with the receipt
   or case number. The next deadline starts from there where the law says so.

What was sent is kept as it was. Changing an answer later changes the next document, not
the one you sent.

If it turns out that nothing had to be reported, withdraw the report and say why. Both
stay on the record.

## Reminders

garmr sends a message on every notification channel when a quarter of the time is left,
and another when the deadline has passed. They go out as urgent. A reminder counts as
given when at least one channel has taken it, so a mail server that is down does not use
it up. The next deadline also stands in the Command Center.

With no channel configured there is nobody to remind. Check
[System, Health & alerts](configuration.md) before you need it.

## What garmr offers, and what it leaves out

It offers the time of the first event, which rules matched on which hosts, the source
addresses, the analyst's decision, and the response actions garmr carried out. It looks at
the investigation and the ones linked to it, so link what belongs to the same incident
before you start.

It leaves out user names and the text of log lines: an authority should not be sent
personal data it does not need. If a name is necessary, write it yourself.

## The case as a document

**Open case file** on an investigation writes all of it: what set it off, what people
decided, what the language model thought, kept apart from what people decided, what happened
when, linked cases and reports. This one does hold user names and log lines. It is for your
own colleagues, an auditor or the police, not for a form.

Both documents open as a page to print or save as PDF. `?format=markdown` gives a text file.
Every one that is written out is noted in the audit ledger.

## Settings

```toml
[organization]
name = "Example Water AB"
registration_number = "556000-0000"
contact = "Security on call, +46 8 000 00 00, security@example.com"

[cases]
report_templates_dir = "/etc/garmr/report-templates"
```

Put a file in `report_templates_dir` to add a duty, or to replace a built-in one: a file
with the same `id` takes its place. That is also how to have the questions in your own
language. Start from the built-in files in `crates/garmr-core/src/report/`. A file with an
error stops reports from being started, and says what is wrong: the one that is missing may
be the one the law asks for.

A report keeps the template it was started with.

## For scripts

| | |
|---|---|
| `GET /api/report-templates` | the duties |
| `GET /api/reports?case_id=…` | the reports, with what is due next |
| `POST /api/reports` | `{"case_id", "template", "known_at"}` starts one |
| `GET /api/reports/{id}` | one report, with what garmr can offer |
| `POST /api/reports/{id}/answers` | `{"answers": {"<question>": "…"}}` |
| `GET /api/reports/{id}/document?stage=…&format=html\|markdown` | the document |
| `POST /api/reports/{id}/sent` | `{"stage", "at", "reference"}` |
| `POST /api/reports/{id}/withdraw` | `{"reason"}` |
| `GET /api/cases/{id}/document?format=html\|markdown` | the case as a document |

Reading takes the viewer role, writing the analyst role.

Cases with a report are kept by `garmr cases prune`.
