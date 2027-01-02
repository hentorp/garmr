// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Incident reports to an authority: what has to be said, by when, and what has
//! been said so far.
//!
//! The law is data here. A [`ReportTemplate`] is a TOML file that names the stages
//! of one reporting duty, their deadlines and what each has to contain. garmr ships
//! a few, and an installation can add its own or replace one by its id, in its own
//! language.
//!
//! A person decides that an incident must be reported, and when that was known;
//! the clocks run from there. garmr fills in nothing by itself. It offers what it
//! has seen next to each question, and the answer is what a person writes. Nor does
//! it send anything: the report is carried to the authority by hand, and noted here
//! as sent.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Duration, Months, Utc};
use serde::{Deserialize, Serialize};

const BUILT_IN: [&str; 3] = [
    include_str!("report/se-mcffs-2026-8.toml"),
    include_str!("report/eu-nis2.toml"),
    include_str!("report/eu-gdpr-33.toml"),
];

/// One reporting duty.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportTemplate {
    pub id: String,
    pub title: String,
    /// The act or regulation it follows.
    pub basis: String,
    #[serde(default)]
    pub url: String,
    /// Who receives it, and where.
    pub submit_to: String,
    /// What the first clock counts from, in words that finish "the time …".
    pub clock_starts: String,
    /// What to know before starting.
    #[serde(default)]
    pub advice: String,
    #[serde(rename = "stage")]
    pub stages: Vec<Stage>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub id: String,
    pub title: String,
    /// Where the duty is written.
    #[serde(default)]
    pub reference: String,
    pub within: Within,
    /// The stage whose sending starts this clock. Left out, it is the moment the
    /// incident became known.
    #[serde(default)]
    pub after: Option<String>,
    /// It repeats what the earlier stages said, brought up to date.
    #[serde(default)]
    pub updates: bool,
    /// Needed only in some incidents. It has a date, and nobody is reminded of it.
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub note: String,
    #[serde(rename = "field")]
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Within {
    Hours(u32),
    Months(u32),
}

impl Within {
    fn from(self, start: DateTime<Utc>) -> DateTime<Utc> {
        match self {
            Self::Hours(h) => start + Duration::hours(h.into()),
            Self::Months(m) => start
                .checked_add_months(Months::new(m))
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub id: String,
    pub label: String,
    /// What garmr can offer next to the question.
    #[serde(default)]
    pub garmr: Option<Known>,
}

/// What garmr can say about an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Known {
    /// Who runs this installation, from `[organization]`.
    Organization,
    /// What was detected, when and where.
    Course,
    FirstSeen,
    LastSeen,
    /// What an analyst concluded.
    Assessment,
    /// The hosts the cases are about.
    Systems,
    /// The addresses the cases came from.
    Indicators,
    /// What was done, as far as garmr was part of it.
    Measures,
}

impl ReportTemplate {
    pub fn parse(text: &str) -> Result<Self, String> {
        let t: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        t.check()?;
        Ok(t)
    }

    /// The file says what it means: ids are unique, and every stage another one
    /// waits for comes before it.
    fn check(&self) -> Result<(), String> {
        if self.id.is_empty() || self.stages.is_empty() {
            return Err("a template needs an id and at least one stage".into());
        }
        let mut stages: Vec<&str> = Vec::new();
        let mut fields: Vec<&str> = Vec::new();
        for s in &self.stages {
            if let Some(after) = &s.after {
                if !stages.contains(&after.as_str()) {
                    return Err(format!(
                        "stage {} waits for {after}, which does not come before it",
                        s.id
                    ));
                }
            }
            if stages.contains(&s.id.as_str()) {
                return Err(format!("two stages are called {}", s.id));
            }
            stages.push(&s.id);
            for f in &s.fields {
                if fields.contains(&f.id.as_str()) {
                    return Err(format!("two fields are called {}", f.id));
                }
                fields.push(&f.id);
            }
        }
        Ok(())
    }

    /// The templates of this installation: those in `dir`, and the built-in ones
    /// that none of them replaces. A file that cannot be read is an error and not a
    /// template less: it may be the one the law here asks for.
    pub fn load(dir: Option<&Path>) -> Result<Vec<Self>, String> {
        let mut all: Vec<Self> = Vec::new();
        if let Some(dir) = dir {
            let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let mut files: Vec<_> = entries
                .filter_map(|e| Some(e.ok()?.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "toml"))
                .collect();
            files.sort();
            for path in files {
                let t = std::fs::read_to_string(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|text| Self::parse(&text))
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if all.iter().any(|o| o.id == t.id) {
                    return Err(format!("{}: {} is defined twice", path.display(), t.id));
                }
                all.push(t);
            }
        }
        for text in BUILT_IN {
            let t = Self::parse(text)?;
            if !all.iter().any(|o| o.id == t.id) {
                all.push(t);
            }
        }
        Ok(all)
    }

    pub fn stage(&self, id: &str) -> Option<&Stage> {
        self.stages.iter().find(|s| s.id == id)
    }

    pub fn has_field(&self, id: &str) -> bool {
        self.stages
            .iter()
            .any(|s| s.fields.iter().any(|f| f.id == id))
    }

    /// Everything stage `id` has to contain: what is new in it, and after that what
    /// it brings up to date from the stages before.
    pub fn contents(&self, id: &str) -> Vec<(&Stage, &Field)> {
        let Some(at) = self.stages.iter().position(|s| s.id == id) else {
            return Vec::new();
        };
        let earlier = if self.stages[at].updates { at } else { 0 };
        std::iter::once(&self.stages[at])
            .chain(&self.stages[..earlier])
            .flat_map(|s| s.fields.iter().map(move |f| (s, f)))
            .collect()
    }
}

/// A report that somebody has decided must be made.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentReport {
    pub id: String,
    pub case_id: String,
    /// The duty as it read when the report was started. A template that changes
    /// later does not change what was asked in this one.
    pub template: ReportTemplate,
    /// When the incident became known as one that must be reported.
    pub known_at: DateTime<Utc>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// What has been answered, by field id.
    #[serde(default)]
    pub answers: BTreeMap<String, String>,
    /// What has been sent, by stage id.
    #[serde(default)]
    pub sent: BTreeMap<String, Sent>,
    /// The reminders that have gone out, so that a restart repeats none.
    #[serde(default)]
    pub reminded: BTreeMap<String, Reminder>,
    /// Set when it turned out that nothing had to be reported.
    #[serde(default)]
    pub withdrawn: Option<Withdrawn>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sent {
    pub at: DateTime<Utc>,
    pub by: String,
    /// The receipt or case number the authority gave.
    #[serde(default)]
    pub reference: String,
    /// What it said. Later changes to the answers do not change it.
    #[serde(default)]
    pub answers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Withdrawn {
    pub at: DateTime<Utc>,
    pub by: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reminder {
    Soon,
    Overdue,
}

impl IncidentReport {
    /// When `stage` has to be sent. While the stage it waits for has not been sent,
    /// the date counts from when that one is due: the earliest it can be.
    pub fn due(&self, stage: &Stage) -> DateTime<Utc> {
        let start = match &stage.after {
            None => self.known_at,
            Some(id) => match (self.sent.get(id), self.template.stage(id)) {
                (Some(sent), _) => sent.at,
                (None, Some(before)) => self.due(before),
                (None, None) => self.known_at,
            },
        };
        stage.within.from(start)
    }

    /// The stages that are still to be sent, in the order they fall due.
    pub fn remaining(&self) -> Vec<(&Stage, DateTime<Utc>)> {
        if self.withdrawn.is_some() {
            return Vec::new();
        }
        let mut left: Vec<_> = self
            .template
            .stages
            .iter()
            .filter(|s| !self.sent.contains_key(&s.id))
            .map(|s| (s, self.due(s)))
            .collect();
        left.sort_by_key(|(_, due)| *due);
        left
    }

    /// The next thing that must be sent.
    pub fn next(&self) -> Option<(&Stage, DateTime<Utc>)> {
        self.remaining().into_iter().find(|(s, _)| !s.optional)
    }

    /// The reminders that should go out now. Each is given once: when a quarter of
    /// the time is left, and when it has run out.
    pub fn reminders(&self, now: DateTime<Utc>) -> Vec<(&Stage, DateTime<Utc>, Reminder)> {
        self.remaining()
            .into_iter()
            .filter(|(s, _)| !s.optional)
            .filter_map(|(s, due)| {
                let whole = s.within.from(now) - now;
                let level = if due <= now {
                    Reminder::Overdue
                } else if due - now <= whole / 4 {
                    Reminder::Soon
                } else {
                    return None;
                };
                let given = self.reminded.get(&s.id);
                given.is_none_or(|g| *g < level).then_some((s, due, level))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn report(template: &str, known_at: &str) -> IncidentReport {
        let template = ReportTemplate::load(None)
            .unwrap()
            .into_iter()
            .find(|t| t.id == template)
            .unwrap();
        IncidentReport {
            id: "r1".into(),
            case_id: "c1".into(),
            template,
            known_at: at(known_at),
            created_by: "anna".into(),
            created_at: at(known_at),
            updated_at: at(known_at),
            answers: BTreeMap::new(),
            sent: BTreeMap::new(),
            reminded: BTreeMap::new(),
            withdrawn: None,
        }
    }

    fn sent(when: &str) -> Sent {
        Sent {
            at: at(when),
            by: "anna".into(),
            reference: String::new(),
            answers: BTreeMap::new(),
        }
    }

    #[test]
    fn the_swedish_deadlines_are_the_ones_in_the_regulation() {
        let mut r = report("se-mcffs-2026-8", "2027-01-31T10:00:00Z");
        let due = |r: &IncidentReport, id: &str| r.due(r.template.stage(id).unwrap());
        assert_eq!(due(&r, "early"), at("2027-02-01T10:00:00Z"));
        assert_eq!(due(&r, "notification"), at("2027-02-03T10:00:00Z"));
        // Not sent yet: a month after it is due at the latest.
        assert_eq!(due(&r, "final"), at("2027-03-03T10:00:00Z"));
        // Sent a day early: a month from then.
        r.sent
            .insert("notification".into(), sent("2027-02-02T09:00:00Z"));
        assert_eq!(due(&r, "final"), at("2027-03-02T09:00:00Z"));
        assert_eq!(r.next().unwrap().0.id, "early");
        r.sent.insert("early".into(), sent("2027-02-01T09:00:00Z"));
        assert_eq!(r.next().unwrap().0.id, "final");
        // The status report is for some incidents only.
        assert_eq!(r.remaining().len(), 2);
        r.sent.insert("final".into(), sent("2027-03-01T09:00:00Z"));
        assert!(r.next().is_none());
    }

    #[test]
    fn a_later_stage_repeats_what_the_earlier_ones_said() {
        let t = report("se-mcffs-2026-8", "2027-01-01T00:00:00Z").template;
        let ids = |stage: &str| -> Vec<String> {
            t.contents(stage)
                .iter()
                .map(|(_, f)| f.id.clone())
                .collect()
        };
        assert_eq!(ids("early").len(), 8, "the eight points of 2 kap. 3 §");
        let notification = ids("notification");
        assert_eq!(notification.len(), 8 + 6, "and the six of 4 §");
        assert_eq!(notification[0], "occurred", "what is new comes first");
        assert_eq!(ids("final").len(), 8 + 6 + 8);
        assert_eq!(ids("status").len(), 4, "a status report stands alone");
        assert!(ids("nothing").is_empty());
    }

    #[test]
    fn each_reminder_is_given_once_and_none_after_it_is_sent() {
        let mut r = report("se-mcffs-2026-8", "2027-01-10T00:00:00Z");
        let given = |r: &IncidentReport, now: &str| -> Vec<(String, Reminder)> {
            r.reminders(at(now))
                .into_iter()
                .map(|(s, _, level)| (s.id.clone(), level))
                .collect()
        };
        assert!(given(&r, "2027-01-10T17:00:00Z").is_empty());
        let soon = [("early".to_string(), Reminder::Soon)];
        assert_eq!(given(&r, "2027-01-10T18:00:00Z"), soon);
        r.reminded.insert("early".into(), Reminder::Soon);
        assert!(given(&r, "2027-01-10T19:00:00Z").is_empty());
        let over = [("early".to_string(), Reminder::Overdue)];
        assert_eq!(given(&r, "2027-01-11T00:00:00Z"), over);
        r.sent.insert("early".into(), sent("2027-01-11T00:10:00Z"));
        assert!(given(&r, "2027-01-11T01:00:00Z").is_empty());
        // A reminder is never given for a report that was withdrawn.
        r.sent.clear();
        r.withdrawn = Some(Withdrawn {
            at: at("2027-01-11T01:00:00Z"),
            by: "anna".into(),
            reason: "not significant".into(),
        });
        assert!(given(&r, "2027-02-11T01:00:00Z").is_empty());
    }

    #[test]
    fn an_installation_replaces_a_template_by_its_id_and_hears_of_a_bad_one() {
        let dir = tempfile::tempdir().unwrap();
        let swedish = BUILT_IN[0].replace("Early warning", "Upplysning");
        std::fs::write(dir.path().join("se.toml"), &swedish).unwrap();
        let all = ReportTemplate::load(Some(dir.path())).unwrap();
        assert_eq!(all.len(), BUILT_IN.len());
        let se = all.iter().find(|t| t.id == "se-mcffs-2026-8").unwrap();
        assert_eq!(se.stages[0].title, "Upplysning");

        let bad = swedish.replace("after = \"notification\"", "after = \"notificaton\"");
        std::fs::write(dir.path().join("se.toml"), bad).unwrap();
        let err = ReportTemplate::load(Some(dir.path())).unwrap_err();
        assert!(
            err.contains("se.toml") && err.contains("notificaton"),
            "{err}"
        );
        assert!(ReportTemplate::load(Some(&dir.path().join("no"))).is_err());
    }
}
