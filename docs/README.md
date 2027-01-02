# garmr documentation

Self-hosted security monitoring. This index maps the docs; start with the
[root README](../README.md) for what garmr is and how to run it.

## Architecture

The detection, governance, and learning planes.

| Doc | Covers |
|---|---|
| [adaptive-audit-soc](architecture/adaptive-audit-soc.md) | The audit-first SOC initiative and its phases |
| [access-policy-engine](architecture/access-policy-engine.md) | Policy model, evaluation, `simulate` backtest |
| [application-audit-analytics](architecture/application-audit-analytics.md) | The app-audit detection plane (stateless + stateful) |
| [user-behavior-analytics](architecture/user-behavior-analytics.md) | Per-user baselines, footprint, peer groups |
| [postgresql-audit](architecture/postgresql-audit.md) | pgAudit ingestion and normalisation |
| [environment-model](architecture/environment-model.md) | The temporal environment model + anti-poisoning gate |
| [hybrid-investigation-search](architecture/hybrid-investigation-search.md) | Full-text + semantic + Query-IR search |
| [governed-persistence](architecture/governed-persistence.md) | Versioned registry: policies/catalog/monitoring/detector configs |
| [learning-plane](architecture/learning-plane.md) | Offline, human-gated learning; champion/challenger |
| [shadow-evaluation](architecture/shadow-evaluation.md) | **DoD 19** live champion/challenger shadow evaluation |
| [model-routing](architecture/model-routing.md) | LLM/model routing by sensitivity and capability |
| [webui-information-architecture](architecture/webui-information-architecture.md) | Console IA (the canonical 12-area map) |

## Operate

| Doc | Covers |
|---|---|
| [access-audit](access-audit.md) | The access-audit alert rules and how they fire |
| [authentication](authentication.md) | Logging in: tokens, passkeys, single sign-on, and inviting a colleague |
| [backup-design](backup-design.md) | Backups on a schedule or by hand, restoring one, and what to keep beside them |
| [enterprise/data-authorization](enterprise/data-authorization.md) | Confining a credential to a subset of event sources, and where that holds |
| [enterprise/defensible-deletion](enterprise/defensible-deletion.md) | Expiring cold archives, the deletion ledger, and what the proof does not cover |
| [enterprise/llm-governance](enterprise/llm-governance.md) | What the model sees, the LLM-off and local postures, and the prefilter's limits |
| [setup/first-run](setup/first-run.md) | From nothing to a running installation: `garmr init` and the setup checklist |
| [operations/configuration](operations/configuration.md) | Settings, notifications, the order of the queue, and how garmr watches itself |
| [operations/configuration-recovery](operations/configuration-recovery.md) | Backing out of a configuration change |
| [operations/incident-reporting](operations/incident-reporting.md) | Reports to an authority (Cybersecurity Act, NIS2, GDPR): deadlines, questions, documents |
| [operations/tls](operations/tls.md) | Encrypting the console, ingest and syslog; client certificates; Vector, rsyslog and FortiGate |
| [operations/log-coverage](operations/log-coverage.md) | Which kinds of security events arrive from which systems, and the monitoring report |
| [operations/metrics](operations/metrics.md) | Scraping /metrics, the shipped alert rules, and the Grafana dashboard |
| [ha-design](ha-design.md) | Replicas that read, and what moving over to one takes |
| [security/api-credentials](security/api-credentials.md) | Credentials for programs that call the API |
| [security/secret-storage](security/secret-storage.md) | Where garmr keeps its secrets, and what the console can do with them |
| [security/recovery](security/recovery.md) | Getting back in when a passkey is lost |
| [enterprise/audit-coverage](enterprise/audit-coverage.md) | What is written in the audit ledger, and what happens when it cannot be |
| [operations/source-onboarding](operations/source-onboarding.md) | Connecting a log source: Linux, Windows, Microsoft 365, Entra ID, firewalls, PostgreSQL, OCSF, and what each has been tested against |
| [retention-and-scale](retention-and-scale.md) | Retention tiers, cold archives, scale envelope |
| [airgap](airgap.md) | The Skidbladnir airgapped profile (no egress) |
| [local-llm](local-llm.md) | Running the agent on a local LLM (Ollama / llama.cpp) + GPU |
| [supply-chain](supply-chain.md) | SBOM, provenance, signed releases |
| [packaging/pgaudit-collector](packaging/pgaudit-collector.md) | The pgAudit collector: systemd unit, spool, install |

## Lab & verification

| Doc | Covers |
|---|---|
| `scripts/resilience-harness.sh` | **DoD 23/25** resilience/airgap scenarios (safety-interlocked) |
| `garmr synth-eval` | **DoD 21** labeled detection eval (recall/FPR over the fused pipeline) |

## WebUI

The console guides live under [webui/](webui/): the
[analyst](webui/analyst-guide.md), [operator](webui/operator-guide.md), and
[admin](webui/admin-guide.md) guides, plus
[information-architecture](webui/information-architecture.md),
[design-system](webui/design-system.md), [accessibility](webui/accessibility.md),
and [testing](webui/testing.md).

## Threat models

The invariants each subsystem defends, and the attacks it must survive:
[insider-risk](threat-models/insider-risk.md),
[audit-log-poisoning](threat-models/audit-log-poisoning.md),
[baseline-poisoning](threat-models/baseline-poisoning.md),
[sensitive-search-and-export](threat-models/sensitive-search-and-export.md),
and the cross-cutting
[audit-integrity](threat-model-audit-integrity.md) and
[learning-and-poisoning](threat-model-learning-and-poisoning.md) models.

## Status & decisions

- [status/alpha-status](status/alpha-status.md) — what is implemented, gated, experimental, or planned
- [adr/](adr/) — architecture decision records

## Reference

- [cli-reference](cli-reference.md) — every `garmr` subcommand
