// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Which kinds of security events arrive, from which systems ([`crate::coverage`]), and
//! a report over a period for whoever answers for it.

use std::collections::{BTreeMap, BTreeSet};

use axum::response::Response;
use chrono::{DateTime, Utc};
use garmr_core::coverage::LogKind;
use garmr_core::{AnalystDecision, Case, CaseState, IncidentReport};

use super::document::{Block, Document, Format};
use super::*;
use crate::coverage::System;

/// Where the demand to log these kinds of events is written down.
const BASIS: &str = "MCFFS 2026:11, chapter 4, section 21";

/// The period asked for, in days. A month, unless something else is said.
fn days(p: &HashMap<String, String>) -> Result<i64, (StatusCode, String)> {
    match p.get("days").map(|d| d.parse::<i64>()) {
        None => Ok(30),
        Some(Ok(d)) if (1..=400).contains(&d) => Ok(d),
        Some(_) => Err(bad("days must be a number from 1 to 400")),
    }
}

/// How many systems have sent each kind, and when one last did.
fn by_kind(systems: &[System]) -> Vec<(LogKind, usize, Option<DateTime<Utc>>)> {
    LogKind::ALL
        .into_iter()
        .map(|kind| {
            let seen = systems.iter().filter_map(|s| s.kinds.get(&kind));
            (kind, seen.clone().count(), seen.max().copied())
        })
        .collect()
}

/// GET /api/log-coverage?days=30
pub(super) async fn log_coverage(
    State(st): State<ApiState>,
    Query(p): Query<HashMap<String, String>>,
) -> ApiResult {
    let days = days(&p)?;
    let now = Utc::now();
    let from = now - chrono::Duration::days(days);
    let (senders, full) = crate::coverage::current();
    let systems = crate::coverage::systems(&senders, from, now);
    let kinds: Vec<Value> = by_kind(&systems)
        .into_iter()
        .map(|(kind, systems, last)| {
            json!({
                "id": kind.as_str(),
                "label": kind.label(),
                "systems": systems,
                "last": last,
            })
        })
        .collect();
    Ok(Json(json!({
        "days": days,
        "basis": BASIS,
        // Only a writer receives anything to count.
        "counting": !st.read_only,
        // Before this nothing was counted, so a shorter time than `days` says less.
        "counted_since": senders.iter().map(|s| s.first).min(),
        "some_left_out": full,
        "kinds": kinds,
        "systems": systems.iter().map(|s| json!({
            "source": s.source,
            "service": s.service,
            "log_type": s.log_type,
            "hosts": s.hosts,
            "silent_hosts": s.silent.iter().map(|(host, last)| json!({
                "host": host, "last": last,
            })).collect::<Vec<_>>(),
            "first": s.first,
            "last": s.last,
            "kinds": s.kinds.iter().map(|(k, last)| (k.as_str(), *last))
                .collect::<BTreeMap<_, _>>(),
        })).collect::<Vec<_>>(),
    })))
}

/// GET /api/log-coverage/document?days=30&format=html|markdown — what was watched and
/// what came of it, for a management group, an auditor or an authority.
pub(super) async fn period_document(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Query(p): Query<HashMap<String, String>>,
) -> Result<Response, (StatusCode, String)> {
    let format = Format::parse(p.get("format").map(String::as_str)).map_err(bad)?;
    let days = days(&p)?;
    let now = Utc::now();
    let from = now - chrono::Duration::days(days);
    let state = &st.store.state;
    let (senders, full) = crate::coverage::current();
    let period = Period {
        from,
        now,
        counted_since: senders.iter().map(|s| s.first).min(),
        full,
        systems: crate::coverage::systems(&senders, from, now),
        cases: state.list_cases().map_err(oops)?,
        decisions: state.list_decisions().map_err(oops)?,
        reports: state.list_incident_reports().map_err(oops)?,
        problems: crate::watch::current()
            .into_iter()
            .map(|p| p.title)
            .collect(),
        backup: (st.cfg.backup.interval_secs > 0).then(|| crate::watch::latest_backup().0),
        by: super::report::exported(&st, &headers, "period_report", &days.to_string()),
    };
    Ok(period.document().respond(format))
}

struct Period {
    from: DateTime<Utc>,
    now: DateTime<Utc>,
    counted_since: Option<DateTime<Utc>>,
    full: bool,
    systems: Vec<System>,
    cases: Vec<Case>,
    decisions: Vec<AnalystDecision>,
    reports: Vec<IncidentReport>,
    problems: Vec<String>,
    /// `None` where no backups are scheduled, `Some(None)` where none is taken yet.
    backup: Option<Option<DateTime<Utc>>>,
    by: String,
}

fn day(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d").to_string()
}

fn hours(d: chrono::Duration) -> String {
    match d.num_minutes() {
        m if m < 60 => format!("{m} minutes"),
        m if m < 48 * 60 => format!("{} hours", m / 60),
        m => format!("{} days", m / (24 * 60)),
    }
}

impl Period {
    fn document(&self) -> Document {
        let mut blocks = vec![Block::Facts(vec![
            (
                "Period".into(),
                format!("{} to {}", day(self.from), day(self.now)),
            ),
            (
                "Written out".into(),
                format!(
                    "{} by {}, garmr {}",
                    super::report::time(self.now),
                    self.by,
                    env!("CARGO_PKG_VERSION")
                ),
            ),
        ])];
        self.logging(&mut blocks);
        self.cases(&mut blocks);
        self.to_authorities(&mut blocks);
        self.garmr(&mut blocks);
        Document {
            title: "Security monitoring report".into(),
            name: format!("monitoring-{}", day(self.now)),
            blocks,
        }
    }

    fn logging(&self, blocks: &mut Vec<Block>) {
        blocks.push(Block::Heading("What is logged".into()));
        if let Some(since) = self.counted_since.filter(|s| *s > self.from) {
            blocks.push(Block::Notice(format!(
                "garmr has counted what arrives since {}. What was sent before that is not in this \
                 section.",
                day(since)
            )));
        }
        if self.full {
            blocks.push(Block::Notice(
                "More names of hosts and programs have arrived than garmr keeps count of, so some \
                 systems are missing below."
                    .into(),
            ));
        }
        if self.systems.is_empty() {
            blocks.push(Block::Text("No events arrived.".into()));
            return;
        }
        blocks.push(Block::Text(format!(
            "The kinds of events {BASIS} asks for, and how many of the systems below have sent \
             one. A system that has sent none may have had nothing to tell, or may not be set up \
             to tell it."
        )));
        blocks.push(Block::Table {
            head: vec!["Kind of event".into(), "Systems".into(), "Latest".into()],
            rows: by_kind(&self.systems)
                .into_iter()
                .map(|(kind, systems, last)| {
                    vec![
                        kind.label().into(),
                        match systems {
                            0 => "none".into(),
                            n => n.to_string(),
                        },
                        last.map(day).unwrap_or_else(|| "never".into()),
                    ]
                })
                .collect(),
        });
        blocks.push(Block::Table {
            head: vec![
                "System".into(),
                "Hosts".into(),
                "Latest".into(),
                "Has sent".into(),
            ],
            rows: self
                .systems
                .iter()
                .map(|s| {
                    let kinds: Vec<&str> = s.kinds.keys().map(|k| k.label()).collect();
                    vec![
                        format!("{} ({})", s.service, s.source),
                        s.hosts.to_string(),
                        day(s.last),
                        match kinds.is_empty() {
                            true => "none of the kinds above".into(),
                            false => kinds.join("; "),
                        },
                    ]
                })
                .collect(),
        });
        let silent: BTreeMap<&str, DateTime<Utc>> = self
            .systems
            .iter()
            .flat_map(|s| s.silent.iter().map(|(h, last)| (h.as_str(), *last)))
            .collect();
        if !silent.is_empty() {
            const SHOWN: usize = 50;
            let mut list: Vec<String> = silent
                .iter()
                .take(SHOWN)
                .map(|(host, last)| format!("{host}, since {}", super::report::time(*last)))
                .collect();
            if silent.len() > SHOWN {
                list.push(format!("and {} more", silent.len() - SHOWN));
            }
            blocks.push(Block::Text(
                "These hosts sent events during the period and have now been silent for more than \
                 a day:"
                    .into(),
            ));
            blocks.push(Block::List(list));
        }
    }

    fn cases(&self, blocks: &mut Vec<Block>) {
        blocks.push(Block::Heading("Cases".into()));
        let opened: Vec<&Case> = self
            .cases
            .iter()
            .filter(|c| c.opened_at >= self.from)
            .collect();
        let open = |c: &&Case| c.state != CaseState::Closed;
        // The first decision is when somebody had looked; later ones change it.
        let mut first: HashMap<&str, DateTime<Utc>> = HashMap::new();
        for d in &self.decisions {
            let at = first.entry(&d.case_id).or_insert(d.created_at);
            *at = (*at).min(d.created_at);
        }
        let mut waited: Vec<chrono::Duration> = opened
            .iter()
            .filter_map(|c| first.get(c.id.as_str()).map(|at| *at - c.opened_at))
            .collect();
        waited.sort();
        let mut facts = vec![
            ("Opened in the period".into(), opened.len().to_string()),
            (
                "Of those, looked at by a person".into(),
                waited.len().to_string(),
            ),
        ];
        if let Some(median) = waited.get(waited.len() / 2) {
            facts.push((
                "Median time until a person had decided".into(),
                hours(*median),
            ));
        }
        facts.push((
            "Open now, whenever they were opened".into(),
            self.cases.iter().filter(open).count().to_string(),
        ));
        blocks.push(Block::Facts(facts));

        if !opened.is_empty() {
            let mut levels: BTreeMap<(usize, &str), (usize, usize)> = BTreeMap::new();
            for c in &opened {
                let level = c.trigger.level.as_str();
                let order = ["critical", "high", "medium", "low"]
                    .iter()
                    .position(|l| *l == level)
                    .unwrap_or(4);
                let count = levels.entry((order, level)).or_default();
                count.0 += 1;
                count.1 += usize::from(open(c));
            }
            blocks.push(Block::Table {
                head: vec!["Level".into(), "Opened".into(), "Still open".into()],
                rows: levels
                    .into_iter()
                    .map(|((_, level), (all, open))| {
                        vec![level.into(), all.to_string(), open.to_string()]
                    })
                    .collect(),
            });
        }

        // The latest decision is the one that holds.
        let mut latest: HashMap<&str, &AnalystDecision> = HashMap::new();
        for d in &self.decisions {
            let held = latest.entry(&d.case_id).or_insert(d);
            if d.created_at >= held.created_at {
                *held = d;
            }
        }
        let mut attacks: Vec<(&Case, &AnalystDecision)> = self
            .cases
            .iter()
            .filter_map(|c| latest.get(c.id.as_str()).map(|d| (c, *d)))
            .filter(|(_, d)| {
                d.disposition == garmr_core::Disposition::Malicious && d.created_at >= self.from
            })
            .collect();
        attacks.sort_by_key(|(c, _)| c.opened_at);
        if attacks.is_empty() {
            blocks.push(Block::Text(
                "No case was decided to be an attack in the period.".into(),
            ));
        } else {
            blocks.push(Block::Text("Decided to be an attack:".into()));
            blocks.push(Block::Table {
                head: vec![
                    "Opened".into(),
                    "What".into(),
                    "Host".into(),
                    "Decided by".into(),
                    "Now".into(),
                ],
                rows: attacks
                    .into_iter()
                    .map(|(c, d)| {
                        vec![
                            day(c.opened_at),
                            c.trigger.rule_title.clone(),
                            c.trigger.event.host.to_string(),
                            d.principal.clone(),
                            c.state.as_str().replace('_', " "),
                        ]
                    })
                    .collect(),
            });
        }
    }

    fn to_authorities(&self, blocks: &mut Vec<Block>) {
        blocks.push(Block::Heading("Reports to authorities".into()));
        let rows: Vec<Vec<String>> = self
            .reports
            .iter()
            .filter(|r| r.created_at >= self.from || r.next().is_some())
            .map(|r| {
                let sent: Vec<String> = r
                    .template
                    .stages
                    .iter()
                    .filter_map(|s| r.sent.get(&s.id).map(|at| (s, at)))
                    .map(|(s, sent)| {
                        let late = if sent.at > r.due(s) { ", late" } else { "" };
                        format!("{} {}{late}", s.title, super::report::time(sent.at))
                    })
                    .collect();
                vec![
                    day(r.known_at),
                    r.template.title.clone(),
                    match (&r.withdrawn, sent.is_empty()) {
                        (Some(w), _) => format!("withdrawn {}: {}", day(w.at), w.reason),
                        (None, true) => "nothing sent".into(),
                        (None, false) => sent.join("; "),
                    },
                ]
            })
            .collect();
        if rows.is_empty() {
            blocks.push(Block::Text("None.".into()));
            return;
        }
        blocks.push(Block::Table {
            head: vec!["Known since".into(), "Duty".into(), "Sent".into()],
            rows,
        });
    }

    fn garmr(&self, blocks: &mut Vec<Block>) {
        blocks.push(Block::Heading("garmr itself".into()));
        blocks.push(Block::Facts(vec![(
            "Latest backup".into(),
            match &self.backup {
                None => "none are scheduled".into(),
                Some(None) => "none taken yet".into(),
                Some(Some(at)) => super::report::time(*at),
            },
        )]));
        if self.problems.is_empty() {
            blocks.push(Block::Text("No problems right now.".into()));
        } else {
            let problems: BTreeSet<&String> = self.problems.iter().collect();
            blocks.push(Block::Text("Problems right now:".into()));
            blocks.push(Block::List(problems.into_iter().cloned().collect()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{Server, Setup};
    use super::*;
    use garmr_core::{Event, Role};

    fn event(service: &str, host: &str, message: &str) -> Event {
        Event {
            ts: Utc::now(),
            host: host.into(),
            service: service.into(),
            source: "coverage-test".into(),
            environment: "e".into(),
            severity: "info".into(),
            log_type: "system".into(),
            message: message.into(),
            fields: Default::default(),
        }
    }

    #[tokio::test]
    async fn what_has_arrived_is_told_apart_from_what_has_not() {
        crate::coverage::count(&[
            event(
                "sshd",
                "web-1",
                "Accepted publickey for anna from 192.0.2.7",
            ),
            event("nginx", "web-1", "GET /"),
        ]);
        let server = Server::start(Setup {
            tokens: vec![("henrik", Role::Viewer, "t0ken")],
            ..Default::default()
        })
        .await;
        let auth = [("authorization", "Bearer t0ken")];
        let v = server.get("/api/log-coverage", &auth).await.json();
        let system = |service: &str| {
            v["systems"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["source"] == "coverage-test" && s["service"] == service)
                .unwrap()
                .clone()
        };
        assert!(system("sshd")["kinds"]["access"].is_string());
        assert_eq!(system("nginx")["kinds"], json!({}));
        assert_eq!(v["counting"], true);
        assert_eq!(v["kinds"].as_array().unwrap().len(), LogKind::ALL.len());
        for bad in ["0", "401", "x"] {
            let r = server
                .get(&format!("/api/log-coverage?days={bad}"), &auth)
                .await;
            assert_eq!(r.status, 400, "{bad}");
        }

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut state = server.state.clone();
        state.cfg.detect.rules_dir = root.join("rules");
        state.cfg.detect.correlations_dir = root.join("correlations");
        let Json(rules) = super::super::views::attack_coverage(State(state))
            .await
            .unwrap();
        let rule = |title: &str| {
            rules["techniques"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|t| t["rules"].as_array().unwrap())
                .find(|r| r["title"].as_str().unwrap().contains(title))
                .unwrap_or_else(|| panic!("{title}"))["has_logs"]
                .clone()
        };
        assert_eq!(rule("Brute force followed by"), true);
        assert_eq!(rule("firewall"), false);
    }

    #[test]
    fn a_report_over_a_period_counts_what_belongs_to_it() {
        let now = Utc::now();
        let ago = |d| now - chrono::Duration::days(d);
        let case = |at: DateTime<Utc>, state| {
            let mut c = Case::open(garmr_core::Detection {
                rule_id: "r".into(),
                rule_title: "Root login | <b>".into(),
                level: "high".into(),
                attack: vec![],
                event: event("sshd", "web-1", "m"),
                observed_at: at,
                realert_secs: None,
            });
            c.state = state;
            c
        };
        let (old, fresh, waiting) = (
            case(ago(50), CaseState::Closed),
            case(ago(5), CaseState::Closed),
            case(ago(2), CaseState::New),
        );
        let decision = |c: &Case, after_hours, disposition: &str| -> AnalystDecision {
            serde_json::from_value(json!({
                "case_id": c.id,
                "principal": "anna",
                "disposition": disposition,
                "created_at": c.opened_at + chrono::Duration::hours(after_hours),
            }))
            .unwrap()
        };
        let p = Period {
            from: ago(30),
            now,
            counted_since: Some(ago(10)),
            full: false,
            systems: vec![],
            decisions: vec![
                decision(&old, 1, "malicious"),
                decision(&fresh, 5, "malicious"),
                // Changed afterwards, and that is what holds.
                decision(&fresh, 9, "benign"),
            ],
            cases: vec![old, fresh, waiting],
            reports: vec![],
            problems: vec![],
            backup: None,
            by: "anna".into(),
        };
        let text = p.document().markdown();
        for line in [
            "- Opened in the period: 2",
            "- Of those, looked at by a person: 1",
            "- Median time until a person had decided: 5 hours",
            "- Open now, whenever they were opened: 1",
            "| high | 2 | 1 |",
            "No case was decided to be an attack in the period.",
            "- Latest backup: none are scheduled",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
        assert!(text.contains("garmr has counted what arrives since"));
        assert!(p.document().html().contains("<td>high</td><td>2</td>"));
    }
}
