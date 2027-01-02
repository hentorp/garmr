# garmr WebUI — design system

An operational command-center aesthetic: calm, credible, dense where analysis
benefits from density and spacious where comprehension benefits from space. Light
and dark are equals: the console follows the browser until the operator picks one.

Four things carry the look: an aubergine rail in both themes, lemon for *where you
are*, Manrope, and status shown as a lamp with a shape of its own.

## Where it lives

| File | What it holds |
|------|---------------|
| `assets/console.css` | Every token and every rule. Two token blocks, `:root` (light) and `:root[data-theme="dark"]`; no colour is written anywhere else, and a test keeps it so. |
| `src/theme.rs` | Which theme is on, the switch, and the tests over the token blocks. |
| `src/icons.rs` | The line drawings: one per area, plus the few controls that need one. |
| `assets/manrope-*.woff2` | Manrope 400/600/800, self-hosted so an air-gapped console renders the same (SIL OFL 1.1, `assets/manrope-OFL.txt`). |
| `assets/garmr-card.webp` | garmr's own card, shown on the login page. |

The login page (`garmr-cli/src/api/login.html`) is served before anyone is signed in
and carries its own small stylesheet. Both pages set the saved theme in a script
before the first paint; `garmr serve` hashes those scripts into the CSP at startup.

## Tokens

- **Surfaces** — `--page`, `--card`, `--raised`, `--hover`, `--rule`, `--rule-strong`.
- **Ink** — `--ink`, `--sub`, and `--muted` for what is disabled or decorative.
- **Reserved status** — `--good`, `--hold`, `--bad`; `--ai` (blue) for model output.
- **Brand** — `--rail*` (aubergine and what stands on it), `--here` (lemon),
  `--brand` (links and selection), `--primary` (the one filled button).
- **Shape and size** — `--radius`, `--radius-sm`, the `--t-*` type steps and the
  `--s*` spacing steps. Nothing that lies in the page casts a shadow; `--lift` is for
  what floats above it.

Lemon says one thing, "here": the current area, the focus halo and, in dark, the
tab and the button you are about to use. It is never a status.

## The shell

- **Rail.** Icon over label at 104 px; icon beside label from 1440 px. Its foot says
  whether garmr answers, the version, the role and who is signed in. At 1000 px and
  below it is a drawer, and a bar at the foot of the window carries the health line.
- **Bar.** Breadcrumbs, the finder (Ctrl/Cmd-K), the time range, and the theme
  switch, which says what a press will do.
- **Strips** under the bar: a failed request, on every page. Unfinished setup has its
  strip on the Command Center only; everywhere else a lamp on **System** in the rail
  says it.
- **Command Center** opens with a sentence and a lamp: what needs attention, or that
  the picture is incomplete. It never says "all clear" over a source that failed. Below
  it, each row says what happened, to whom and where, why it is there, and when. Eight
  investigations are listed at most, the worst first, and the last row leads to the rest.

## An investigation

The page answers four questions in the order they are asked: what happened, what garmr
makes of it, what you make of it, and who works on it. In a window of 1180 px or more the
first two stand beside the last two; on a phone they follow in that order. Notes are in
the open. The steps garmr took are folded, because they matter when somebody asks how it
got there and not before.

No verdict is chosen beforehand, and nothing can be saved until one is. The severity
starts from the case's own level. A form that had "benign" filled in would close a
critical case as harmless on one click too many.

On a phone the queue drops its columns: a case is its severity, what happened, and its
state.

## Time

`when.rs` writes every moment: "Today 11:14", "Yesterday 23:40", "2 Jan 11:14", with the
year when it is another one. It is the reader's own clock; the exact moment, with its
zone, is in the title. Log events show seconds (`when_exact`). Nothing else formats a
timestamp, so that two views can never disagree by an hour.

## Events

`event.rs` reads an event for people: who and where ("postgres from 198.51.100.23 on
db-1"), the values in it with names, and the sentence inside a message that is JSON.
Values may stand on the event itself or under `fields`; `event::field` looks in both.

## Reserved severity / status vocabulary

`status.rs` maps every domain state/severity to one of four classes — `pass`,
`warn`, `bad`, `dim` — and the CSS turns the class into the theme's reserved
colour and a **lamp with its own shape**: a red square stops, an orange triangle asks
for a look, a green dot is fine, and an empty ring has no verdict. Only the first two
get a frame, so a page where all is well stays quiet. **Colour is always paired with
the value's own text label** (WCAG 1.4.1); no status is communicated by colour alone.

## Primitives (`ui.rs`)

| Primitive | Use |
|-----------|-----|
| `pill(class, label)` | the status/severity atom |
| `sev_badge`, `state_badge` | severity / lifecycle-state badges |
| `confidence(v)` | a bar + its own `%` text |
| `audit_ref(id)` | a tamper-evident ledger reference (evidence, not decoration) |
| `metric(k, v, cls, on_click)` | a figure in a tile, with a lamp beside it when it means something; tiles share one panel. A count is not a verdict: use `dim` unless the number itself is wrong |
| `facts(pairs)` | detail lists whose values are views, such as links |
| `count(n, one, many)` | "1 event", "57 events". Never "event(s)" |
| `attack_tags(ids)` | ATT&CK techniques, linked to MITRE |
| `baseline_badge(state)` | how far garmr has come in learning what is usual |
| `help_tip(text)`, `InfoPopover` | a "?" or "i" beside the word it explains; opens away from the edge it is close to |
| `page_header(title, blurb)` | self-describing screen header |
| `kv_list(pairs)` | detail lists |
| `empty` / `error_box` / `loading` | the non-happy-path states |
| `disabled_panel(title, feature_state)` | a labelled "not configured / disabled" panel with the exact missing dependency |
| `banner(class, msg)` | inline degraded/info notice |

Shared layout helpers live in `views/mod.rs`: `table(headers, body)` (wrapped in an
`overflow-x: auto` container so wide tables scroll inside themselves, never the
page), `tabs(items, current, on_select)`, and the `Fetch` resource with its
`framed(key, empty_msg, body)` state wrapper.

## System-state language

The console distinguishes, everywhere, between: **healthy**, **degraded**,
**disabled**, **not configured**, **learning**, **waiting for approval**,
**failed**, **stale**, and **incomplete data** — each with text + iconography +
an accessible label, never colour alone. The capability manifest's per-feature
`{state, reason}` drives the disabled/degraded panels.

## AI vs human

Model-generated content is fenced in a distinct blue-tinted **AI card** tagged
`AI`, always carrying a note to check it against what happened; human judgement lives
in a form and in notes of its own. They are never visually merged. When the model has no
verdict the card says so, and why.

## Motion & density

- Motion is minimal and reduced-motion-aware (a spinner, a drawer slide). A page does
  not animate in: a filter rebuilds the view and would replay it.
- Tables are dense (7 px row padding, tabular-nums) with sticky headers; prose and
  headers are spacious. No card-soup, no gradients/glow, no colour-only severity,
  no tiny-gray-text as the primary presentation, no raw-JSON-blob defaults (event
  detail is structured; raw payload is a collapsed `<details>`).
