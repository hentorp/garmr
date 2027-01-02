# garmr WebUI — accessibility

Target: **WCAG 2.2 AA** where practical for a dense analyst console.

## Implemented

- **Colour is never the only signal.** Every severity/status/confidence/data-quality
  indicator pairs its reserved colour with a text label (WCAG 1.4.1). See
  `status.rs` + the `ui::*` badges.
- **Contrast.** Normal text meets 4.5:1 on every background it is used on, in both
  themes — measured, not assumed. `theme.rs` computes it in a unit test for every
  ink and status token on every surface, so a changed colour that fails does not
  build. `--muted` is kept for what is disabled or decorative.
- **A lamp that stands alone is also said.** Where a shape is not followed by its own
  word, such as in a tile, the word is there for a screen reader (`.vh`).
- **Headings go down one step at a time**: the page's name is `h1`, its sections `h2`,
  what is inside one `h3`.
- **The verdict is a radio group.** Four labelled choices with what each one means, in
  a `fieldset` with a legend, and none chosen beforehand.
- **Keyboard.** All controls are real `<button>`/`<input>`/`<select>`/`<a>` elements
  (no click-only `div`s for actions). A **skip-to-main-content link is the first
  tab stop**. The command palette is Ctrl/Cmd-K; Escape peels one layer at a time
  (palette → entity drawer → navigation drawer). Focus is visible via a
  `:focus-visible` line in the ink colour with a lemon halo around it (the line carries
  the contrast on light, the halo on dark), and navigation moves focus into `<main>` so a
  keyboard user is not left parked in the rail.
- **The page can be scrolled with a keyboard.** `<main>` is what scrolls, so it is a tab
  stop: a page with no button in it can still be read to the end.
- **Tabs.** Full ARIA tab pattern: the tab list is a single tab stop (roving
  tabindex), Arrow/Home/End move selection and focus together, and `aria-controls`
  points at a real `role="tabpanel"` labelled by its tab. `aria-selected` is an
  explicit `"true"`/`"false"` string — passing a Rust bool makes Leptos render a
  bare attribute for true and omit it for false, which left the tabs never
  announcing their state.
- **Modal surfaces.** The confirmation dialog, the command palette and the entity
  drawer are `role="dialog"` with `aria-modal`, move focus in on open, **trap Tab
  and Shift-Tab inside**, close on Escape, and restore focus to the control that
  opened them (`ui::trap_tab`, `ui::manage_modal_focus`).
- **Forms.** Every input, select and search field has an accessible name; a
  placeholder is never used as the label. Validation errors are wired with
  `aria-invalid` and `aria-describedby` pointing at an element that exists.
- **Announcements.** State views are live regions: empty and loading announce
  politely, an error asserts (`role="alert"`), and decorative glyphs are
  `aria-hidden`. The activity toast is `aria-live="polite"`.
- **Landmarks & names.** `<nav aria-label="Primary">`, `<nav aria-label="Breadcrumb">`,
  `<header>`, `<main id="main" tabindex="0">`, `<footer>` status bar; the
  relationship graph `<svg>` has `role="img"` + `aria-label`. Every icon-only
  control carries an `aria-label` — audited across five views.
- **Navigation is real links.** Rail entries, breadcrumbs and table rows are
  `<a href>` with the destination's actual URL, so middle-click, Ctrl-click,
  "open in new tab" and "copy link address" all work; the active destination
  carries `aria-current="page"`. Table rows are no longer mouse-only.
- **Mobile navigation.** At 1000 px and below the rail is an off-canvas drawer with a
  visible toggle (`aria-controls` + live `aria-expanded`), backdrop and Escape to
  close, close-on-navigation, focus moved in and restored, and background scroll
  locked. Controls get 44px targets at phone width.
- **The 3D topology is never the only way to read relationships.** Intelligence ›
  Relationships leads with an **accessible table**; the node-link graph is an opt-in
  accompaniment, and the heavy WebGL 3D map is an explicit, separate "Open 3D map"
  link — not the default surface.
- **Reduced motion.** `@media (prefers-reduced-motion: reduce)` disables all
  transitions/animations.
- **Structured detail, not JSON blobs.** Event detail renders normalized fields as a
  definition list; the raw payload is a collapsed `<details>`.
- **Escaped untrusted content.** All log/model-derived text is rendered as text
  nodes and control-char-stripped (`api::clean`); no untrusted HTML is injected.
- **Themes.** Light and dark both defined with AA-clearing ink tokens; the viewer's
  choice persists (localStorage) and applies before the first paint. With nothing
  chosen the console follows the browser.

## Verification

Browser tests in `crates/garmr-webui/tests/browser.rs` encode the invariants above
that need a DOM: glyph-only controls carry a name, the tab trap's focusable query
excludes disabled controls and anything outside the container, `aria-selected` is
an explicit string, the tab list is one tab stop, the skip link is first, and the
authorization state offers both a route out and a Retry.

An **axe-core pass runs in CI** (`scripts/axe-check.mjs`), failing the build on any
serious or critical violation. To run it on every view, drive a headless browser
against a local `garmr serve` and inject axe-core over the DevTools protocol, which the
page's CSP does not govern. Never weaken the CSP (`connect-src 'self'`) to make a check
pass.

## Known gaps

- **CI's axe-core pass sees the first page only.** It runs against the bundle without a
  server behind it, so it audits the Command Center with every source failing. Run it on
  the other views, as above, when you change one.
- **No assistive-technology pass.** Semantics were verified by DOM inspection and
  automated assertions, not by driving an actual screen reader.
