# garmr WebUI — terminology glossary

**Principle (Phase 4 / product principle 1): one concept has exactly one primary user-facing name.**
A concept may appear in many places, but the *word* must not change between nav, page title, button,
field label, empty state, error, toast, and notification. Internal names (Rust types, enum variants,
env vars, storage-plane names, config keys, CLI verbs) must never surface as the primary user-facing
label.

This file is the source of truth for user-facing wording. When adding UI copy, use the **Preferred**
column and never the **Banned** column. Findings below were inventoried from `crates/garmr-webui/src/`
(see the audit for file:line detail).

---

## Glossary

| Preferred (user-facing) | Description shown to users | Internal name(s) | Banned variants |
|---|---|---|---|
| **Investigation** | A triaged case: evidence, agent analysis, and the analyst's decision. | `Case`, `View::Investigation` | Case, Case item, Detection case, Triage object |
| **Finding** | A single detector hit — a behavior a detector flagged. | detector output | (keep "Finding"; don't reuse it for audit/hunt — see below) |
| **Verification issue** | A problem found while verifying the audit ledger. | "Verification findings" | Verification finding (collides with detector Finding) |
| **Hunt result** | A row returned by a threat hunt. | hunt row | hunt "finding" |
| **Policy violation** | An access that an active policy denies. | violation | (consistent — keep) |
| **What is usual for them** | What garmr has learned about a user, and what departs from it. | baseline, detector band/level/score | behavioral profile, footprint |
| **Set aside** | What garmr has learned about an account or a machine is not trusted, because somebody else may have been using it. Nothing is compared with it until it is taken back and approved, so it makes garmr say less about that account, never more. | `Suspicious` baseline | watch closely, heighten monitoring |
| **Application** | A program that uses your data. | `View::Application` | — |
| **Machine** | Where an event comes from. | `host` | host (in tables and sentences) |
| **Program** | What wrote the event. | `service` | service |
| **Data source** | A configured origin of events. | source | feed |
| **Collector** | An authenticated agent that ships events from a data source. | collector | shipper, ingester |
| **Language model** / **the model** | What assesses investigations and answers questions, on your own network or outside it. | `LlmBackend`, provider, router | LLM backend, provider adapter, "external backend" |
| **Token** (for a program) | What a collector, the CLI or an integration logs in with. | `ApiCredential`, bearer | bearer secret, auth token, API credential |
| **Admin token** | The token in garmr's environment file, for when nobody can log in with a passkey. | `GARMR_ADMIN_TOKEN` | operator token, legacy environment credential |
| **Secret** | A stored provider/integration secret (LLM key, SMTP password, …). Write-only. | sealed store entry | (keep "Secret"; distinct from API credential) |
| **Passkey** | A WebAuthn credential for interactive login. | authenticator | Authenticator (as the primary noun) |
| **Version** (of the configuration) | What was saved, by whom and when. Going back saves a new one. | override revision | revision, rollback |
| **Audit reference** | A pointer to the tamper-evident ledger record for a protected action. | audit token/id | — |
| **Baseline** | What garmr has learned to be normal for somebody or something. | baseline | — (consistent) |
| **The one in use** | The detector settings garmr runs on. | champion | champion |
| **The one on trial** | New settings that judge the same events, and alert nobody. | challenger, shadow | challenger, shadow evaluation |
| **Detector** | A rule/model that produces Findings. | detector, `detector_config` | detector_config (raw) |
| **Detections** (area) | Where detectors, findings, baselines and proposals live. | — | — |

---

## Status / enum label map (never render raw enum variants)

Raw backend values must be mapped to sentence-case, human labels before display. Provide the
accessible label in full even where a compact chip is shown.

| Raw value(s) | User label | Where seen |
|---|---|---|
| `Candidate` / `Trusted` / `Suspicious` / `Retired` (baseline) | Still learning / Learned / Set aside / Retired | `ui::baseline_badge` |
| `Draft` / `Approved` / `Rejected` / `Deprecated` (policy lifecycle) | Draft / Approved / Rejected / Deprecated (sentence-case, keep) | `views/policies.rs` |
| `benign` / `suspicious` / `malicious` / `needs_human` (disposition) | Benign / Suspicious / Malicious / Cannot tell | `VERDICTS` in `views/investigations.rs` |
| `needs_human` (state of an investigation) | Needs a person | `status::state_label` |
| `governed` / `hot` / `restart` (reload class) | With a new version / At once / After a restart | `takes_effect` in `views/system.rs` |
| `structured` / `full_text` / `semantic` (why a search found an event) | filter / words / meaning | `views/audit.rs` |

---

## Words that never lead

These belong in code, in configuration files and in the documentation, never as the first
thing a user reads:

- storage and architecture: plane, lakehouse, warehouse, hot and cold tier, sealed store;
- how a search is made: Query-IR, hybrid, semantic, embedding;
- how a model is run: triage loop, prefilter pass, router, egress;
- evaluation: champion, challenger, shadow, dangerous miss;
- raw values: `needs_human`, `detector_config`, `db_user`.

An environment variable, a file or a command may be named when the user has to act on it,
after a sentence that says what it does: "Passkeys are off. Set `GARMR_WEBAUTHN_RP_ID` on
the server to log in with them."
