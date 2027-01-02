# garmr WebUI — analyst guide

## Start at the Command Center

The first page answers one question: *what needs attention now?* It lists the
investigations that wait for a person, the worst first, then users and machines over
their risk limit, sources that have gone quiet, and anything wrong with the audit ledger.
Each row says what happened, to whom and where, why it is listed, and when, and leads to
where you act on it. The figures above the list do the same.

## Work the queue

**Investigations** opens on everything that is not closed. Search by rule, person,
address or machine. Choose *Mine* or *Not taken* to see whose it is. *Most unusual first*
orders the list by how often the same thing has turned out to matter before.

## Work an investigation

1. **What happened** — the event in its own words, and the values in it. A user, an
   address or a machine is a link: it opens what else garmr knows about it.
   *Show events around it* opens the log of the same machine, from an hour before to an
   hour after.
2. **garmr's assessment** (blue, tagged **AI**) — a verdict, how sure the model is, and
   why. When there is none it says so, and why: no model is in use, the budget is spent,
   or the data may not leave the network. Check it against what happened.
3. **Your decision** — benign, suspicious, malicious, or *cannot tell* when somebody has to
   find out more. Write why, and close the investigation, or save and keep it open. What
   you decide is the decision that counts. It is written to the audit ledger under your
   name.
   If this is something you know about, such as a scanner or a backup job, choose
   *Expect this from … again*. The next one still opens, and comes last in the queue.
4. **Who works on it** — *Take it* puts your name on it. Tags and links to other
   investigations are here too.
5. **Notes** — what you and your colleagues have written. *What garmr has done* unfolds
   every step garmr took.
6. **Reports to authorities** — when the incident has to be reported. See
   [incident reporting](../operations/incident-reporting.md).

*Open case file* gives you the whole investigation as one page to print or save.

## Search the log

**Audit Explorer** searches in three ways:

- **Search** — by the words in an event. With an empty box you see everything from the
  time chosen at the top of the page.
- **Search with filters** — only one machine, program or severity, with or without words.
  Each event says what it was found by: a filter, the words, or their meaning.
- **Ask a question** — garmr's model turns the question into a search, and answers from
  the events it finds. It takes the time from the question, not from the top of the page.
  Nothing is sent to the model until you press *Ask*.

Click an event to see all of it. The address of the page holds the whole search, so you
can send it to a colleague.

## Users and applications

A user's page starts with the investigations they are in and their latest events. Below
is **What is usual for them**: what they use, when they are active and how much they
read, once garmr has seen enough to say. An application's page has the same for a program,
and says if it is missing from your catalog.

## Command palette

Ctrl/Cmd-K from anywhere: jump to a page, open a case/user/host by name, or launch
a search — over real backend entities.

## Reading system state

Anything not *healthy* is labelled — **degraded**, **disabled**, **not configured**,
**learning**, **waiting**, **failed**, **stale** — never a bare colour and never a
generic error. A disabled feature tells you exactly what to configure.
