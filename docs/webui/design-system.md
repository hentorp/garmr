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
- **Strips** under the bar: a failed request, and unfinished setup. Both show on
  every page and at every width.
- **Command Center** opens with a sentence and a lamp: what needs attention, or that
  the picture is incomplete. It never says "all clear" over a source that failed.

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
| `metric(k, v, cls, on_click)` | a figure in a tile; tiles share one panel, and one without a verdict shows none |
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
`AI`, always carrying a "verify against evidence" note; human judgement lives in a
separate **human card** tagged `human`. They are never visually merged (see
Investigations detail).

## Motion & density

- Motion is minimal and reduced-motion-aware (a spinner, a drawer slide). A page does
  not animate in: a filter rebuilds the view and would replay it.
- Tables are dense (7 px row padding, tabular-nums) with sticky headers; prose and
  headers are spacious. No card-soup, no gradients/glow, no colour-only severity,
  no tiny-gray-text as the primary presentation, no raw-JSON-blob defaults (event
  detail is structured; raw payload is a collapsed `<details>`).
