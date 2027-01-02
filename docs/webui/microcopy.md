# garmr WebUI — microcopy standards

Plain language, specific verbs, honest states. Every user-facing string should let a user who did
not build garmr know what will happen and whether it is safe. These rules are enforced by the
terminology glossary (`terminology.md`) and applied incrementally across the console.

## Say it as you would to a colleague

One plain sentence under a title, or none. If a page needs two paragraphs before its
content, the content is what needs work.

- **Words people know.** "Nobody has taken it", not "unassigned". "Machine", "program"
  and "address" in tables, not "host", "service" and "src_ip".
- **Say what it does for them**, not how it is built. "garmr compares new events with this
  from now on", not "promotes the baseline to Trusted".
- **Real numbers and plurals.** "1 event", "57 events", never "event(s)" (`ui::count`).
- **Moments as people say them.** "Today 11:14" (`when.rs`).
- **No chains of dashes, arrows or dots** standing in for a sentence.
- **A help mark only for what the page cannot say itself.** Never two in a row.
- **Colour only for what is wrong.** A count is not a verdict, and a choice as good as
  its opposite, such as being connected to the internet, gets no warning.

## Buttons name their consequence

A button label is a verb + its object, not a bare verb. The user should not have to read the
surrounding context to know what a click does.

| Avoid | Prefer | Why |
|---|---|---|
| Test | Test the model | says what is tested |
| Issue | Create token | says what is created |
| Submit | Close as benign | says what becomes of it |
| Done | I have copied it | says when to press it |
| Apply | Save changes | says what is saved |
| Run | Run audit verification / Run hunt | which operation |

Destructive verbs stay precise (Revoke token, Stop using this policy) and carry a confirmation that
states the impact and whether it can be undone. Do not demand a typed phrase unless the action is
genuinely high-impact.

## No hidden failure, no fake success

A control must never look like it succeeded when it did not. Success and failure messages both
carry information:

- **Success** names *what changed* and links the audit reference where one exists.
  - Good: `Monitoring started for anna@example.internal until 14 Aug 2026. Audit: 8f4…`
  - Bad: `Success.`
- **Failure** says what failed, why (when known), and **whether anything changed**.
  - Good: `Couldn't apply the configuration — validation failed on 2 fields. Nothing was saved.`
  - Bad: `Operation failed.` / `Something went wrong.` / `Invalid input.`

A change that waits for a restart is not "done": say `garmr reads it the next time it starts.`
A field the environment decides is not active: say `The environment wins over the file.`

## Explain disabled and empty states by cause

Never a blank panel or a dead control. Distinguish the reason and give the next step
(`ui::disabled_panel`, `ui::empty`):

- No data yet: `Nobody yet. Users show up here on their own once garmr has received events about what they do.`
- No match: `No events found. Try fewer words, or a longer time.`
- Feature off: `garmr is not set up to follow users. An administrator can turn it on under System › Configuration, Application audit.`
- Blocked by air gap: `garmr is cut off from the internet (air gap), and this model is on it, so it is not used.`
- Still learning: `garmr has not seen enough of them to say. It learns on its own as events arrive.`

## Speak the product's words, not the build's

Internal names never appear as the primary label (see `terminology.md`). Replace:

- storage/plane internals — "Application-audit plane" → "Application audit";
- env vars — a `GARMR_ADMIN_TOKEN` placeholder → "Paste the admin token";
- config keys / CLI verbs as instructions — lead with plain language, show the exact command only
  as a copyable snippet in an offline-operation panel;
- codenames — "CodeVault 3D entity topology" → "3D topology"; "sealed store" → "garmr, encrypted";
- raw enum values — map through friendly labels (`needs_human` → "Needs a person",
  `detector_config` → "Detector config").

## Tone

Calm, direct, and never blaming the user. Prefer "Couldn't reach the model" over "You entered an
invalid endpoint." Keep help to one or two sentences. What needs more belongs in the documentation.
