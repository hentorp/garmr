// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Emptying a case whose event was erased, and the records about it.
//!
//! A case keeps a copy of its event, and the agent, the detectors and the analysts
//! write about it. But a case is also the record of what was found and decided, so an
//! erasure empties it instead of deleting it. The event and every text that can name
//! the subject go. Ids, times, people, dispositions and severities stay.
//!
//! Each type is taken apart without `..`, so that a field added later does not compile
//! until someone has decided whether it can name the subject.

use chrono::{DateTime, Utc};

use crate::{
    ActionEvent, ActionProposal, AgentPrediction, AnalystDecision, Case, CaseState, Detection,
    Event, EvidenceRef, FalseNegativeRecord, FeedbackRecord, IncidentOutcome, MistakeRecord,
    ProposedAction, SchemaValidation, TranscriptEntry, Verdict,
};

/// What stands where an erased text stood.
pub const ERASED: &str = "[erased]";

/// The beginnings of the rule ids that garmr makes from the name of a host, a log
/// source or a user.
const NAMED_AFTER_SUBJECT: [&str; 3] = ["garmr-risk-", "garmr-freq-", "garmr-source-silence-"];

/// An empty text stays empty: nothing was erased there.
fn erase(text: &mut String) {
    if !text.is_empty() {
        *text = ERASED.into();
    }
}

fn erase_rule_id(rule_id: &mut String) {
    // The beginning says which detector it was, and is what other code looks for.
    let named = NAMED_AFTER_SUBJECT.iter().find(|p| rule_id.starts_with(*p));
    if let Some(prefix) = named {
        *rule_id = format!("{prefix}{ERASED}");
    }
}

fn erase_evidence(evidence: &mut [EvidenceRef]) {
    for EvidenceRef { kind: _, id } in evidence {
        erase(id);
    }
}

fn erase_event(event: &mut Event) {
    let Event {
        ts: _,
        host,
        service,
        source,
        environment,
        severity,
        log_type,
        message,
        fields,
    } = event;
    for label in [host, service, source, environment, severity, log_type] {
        *label = "".into();
    }
    erase(message);
    fields.clear();
}

fn erase_detection(detection: &mut Detection) {
    let Detection {
        rule_id,
        rule_title,
        level: _,
        attack: _,
        event,
        observed_at: _,
        realert_secs: _,
    } = detection;
    // A title comes from the rule, except where it is written for the event: by the
    // model in a hunt, and around a value of the event in a comparison with peers.
    if rule_id.starts_with("garmr-hunt-") || rule_id == "app-peer-deviation" {
        erase(rule_title);
    }
    erase_rule_id(rule_id);
    erase_event(event);
}

impl Case {
    /// Empty the case because the erasure `erasure_id` covers its event.
    ///
    /// An open case is closed too. There is nothing left in it to investigate, and the
    /// agent would otherwise triage an empty event.
    pub fn redact(&mut self, erasure_id: &str, at: DateTime<Utc>) {
        let Self {
            id: _,
            dedup_key,
            state,
            trigger,
            event_count: _,
            opened_at: _,
            updated_at,
            transcript,
            verdict,
            assignee: _,
            tags,
            linked_cases: _,
            state_changed_at,
        } = self;
        dedup_key.clear();
        erase_detection(trigger);
        for entry in transcript.iter_mut() {
            let TranscriptEntry {
                at: _,
                actor: _,
                detail,
                entry_id: _,
            } = entry;
            erase(detail);
        }
        if let Some(verdict) = verdict {
            let Verdict {
                disposition: _,
                severity: _,
                confidence: _,
                rationale,
                proposed_action,
            } = verdict;
            erase(rationale);
            proposed_action.iter_mut().for_each(erase);
        }
        // Anything can be a tag. These two are set by garmr itself.
        tags.retain(|tag| tag == "sla:ack" || tag == "sla:resolve");

        let mut detail = format!("Erasure {erasure_id} emptied this case.");
        if *state != CaseState::Closed {
            detail += &format!(" It was {state:?} and is closed now.");
            *state = CaseState::Closed;
            *state_changed_at = Some(at);
            *updated_at = at;
        }
        transcript.push(TranscriptEntry {
            at,
            actor: "system".into(),
            detail,
            entry_id: String::new(),
        });
    }
}

impl AgentPrediction {
    /// Empty it along with its case: see [`Case::redact`].
    pub fn redact(&mut self) {
        let Self {
            prediction_id: _,
            case_id: _,
            model: _,
            runtime: _,
            prompt: _,
            toolset_digest: _,
            detector_versions,
            evidence,
            disposition: _,
            severity: _,
            model_confidence: _,
            calibrated_confidence: _,
            rationale,
            proposed_actions,
            tokens: _,
            latency_ms: _,
            cost_micro_usd: _,
            stop_reason: _,
            schema,
            lesson_set_version: _,
            created_at: _,
            audit_id: _,
        } = self;
        detector_versions.iter_mut().for_each(erase_rule_id);
        erase_evidence(evidence);
        erase(rationale);
        for ProposedAction { kind, arg } in proposed_actions {
            // Not an `ActionKind`: this is the text of the verdict.
            erase(kind);
            erase(arg);
        }
        match schema {
            SchemaValidation::Valid | SchemaValidation::Defaulted { fields: _ } => {}
            SchemaValidation::Invalid { error } => erase(error),
        }
    }
}

impl AnalystDecision {
    /// Empty it along with its case: see [`Case::redact`].
    pub fn redact(&mut self) {
        let Self {
            decision_id: _,
            case_id: _,
            principal: _,
            disposition: _,
            severity: _,
            reason_codes,
            narrative,
            accepted_evidence,
            rejected_evidence,
            prediction_correct: _,
            important_evidence_missed: _,
            proposed_action_justified: _,
            supersedes: _,
            created_at: _,
            audit_id: _,
        } = self;
        // Meant as codes, but anything can be written there.
        reason_codes.iter_mut().for_each(erase);
        erase(narrative);
        erase_evidence(accepted_evidence);
        erase_evidence(rejected_evidence);
    }
}

impl IncidentOutcome {
    /// Empty it along with its case: see [`Case::redact`].
    pub fn redact(&mut self) {
        let Self {
            outcome_id: _,
            case_id: _,
            resolution: _,
            source: _,
            disposition: _,
            severity: _,
            narrative,
            supersedes: _,
            created_at: _,
            audit_id: _,
        } = self;
        erase(narrative);
    }
}

impl FeedbackRecord {
    /// Empty it along with its case: see [`Case::redact`].
    pub fn redact(&mut self) {
        let Self {
            feedback_id: _,
            case_id: _,
            prediction_id: _,
            principal: _,
            label: _,
            note,
            created_at: _,
            audit_id: _,
        } = self;
        erase(note);
    }
}

impl FalseNegativeRecord {
    /// Empty it along with its case: see [`Case::redact`].
    pub fn redact(&mut self) {
        let Self {
            fn_id: _,
            case_id: _,
            principal: _,
            discovered_via,
            disposition: _,
            severity: _,
            narrative,
            evidence,
            created_at: _,
            audit_id: _,
        } = self;
        erase(discovered_via);
        erase(narrative);
        erase_evidence(evidence);
    }
}

impl MistakeRecord {
    /// Empty it along with its case: see [`Case::redact`].
    pub fn redact(&mut self) {
        let Self {
            mistake_id: _,
            case_id: _,
            principal: _,
            category: _,
            narrative,
            created_at: _,
            audit_id: _,
        } = self;
        erase(narrative);
    }
}

impl ActionProposal {
    /// Empty it along with its case: see [`Case::redact`].
    ///
    /// Its state stays. The executor refuses one that is still waiting, because what is
    /// left is neither an address nor a host.
    pub fn redact(&mut self) {
        let Self {
            id: _,
            kind: _,
            arg,
            case_id: _,
            rationale,
            state: _,
            created_at: _,
            decided_at: _,
            executed_at: _,
            result,
            audit,
        } = self;
        erase(arg);
        erase(rationale);
        result.iter_mut().for_each(erase);
        for event in audit {
            let ActionEvent {
                at: _,
                actor: _,
                detail,
            } = event;
            erase(detail);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{de::DeserializeOwned, Serialize};
    use serde_json::{json, Value};

    const T0: &str = "2026-01-01T00:00:00Z";
    const T1: &str = "2026-01-02T00:00:00Z";

    /// `record` is a whole record, so that the fields an erasure keeps are compared too:
    /// only the ones in `changed` may differ afterwards.
    fn check<T: Serialize + DeserializeOwned>(
        redact: impl FnOnce(&mut T),
        record: Value,
        changed: Value,
    ) {
        let mut read: T = serde_json::from_value(record.clone()).unwrap();
        assert_eq!(json!(read), record, "a whole record");
        redact(&mut read);
        let mut expected = record;
        for (key, value) in changed.as_object().unwrap() {
            expected[key] = value.clone();
        }
        assert_eq!(json!(read), expected);
    }

    fn detection(rule_id: &str, title: &str) -> Value {
        json!({
            "rule_id": rule_id,
            "rule_title": title,
            "level": "high",
            "attack": ["T1110"],
            "event": {
                "ts": T0,
                "host": "web",
                "service": "sshd",
                "source": "journald",
                "environment": "prod",
                "severity": "warning",
                "log_type": "system",
                "message": "anna from 203.0.113.7",
                "fields": { "src_ip": "203.0.113.7", "user": "anna" },
            },
            "observed_at": T0,
            "realert_secs": 60,
        })
    }

    fn erased_detection(rule_id: &str, title: &str) -> Value {
        let mut detection = detection(rule_id, title);
        detection["event"] = json!({
            "ts": T0,
            "host": "",
            "service": "",
            "source": "",
            "environment": "",
            "severity": "",
            "log_type": "",
            "message": "[erased]",
            "fields": {},
        });
        detection
    }

    fn case(state: &str) -> Value {
        json!({
            "id": "case-1",
            "dedup_key": "ssh-brute-force|web|203.0.113.7",
            "state": state,
            "trigger": detection("ssh-brute-force", "SSH brute force"),
            "event_count": 7,
            "opened_at": T0,
            "updated_at": T0,
            "transcript": [
                { "at": T0, "actor": "tool:query_events", "detail": "anna", "entry_id": "" },
                { "at": T0, "actor": "analyst:bo", "detail": "anna", "entry_id": "note-1" },
            ],
            "verdict": {
                "disposition": "malicious",
                "severity": 9,
                "confidence": 0.5,
                "rationale": "anna",
                "proposed_action": "block 203.0.113.7",
            },
            "assignee": "bo",
            "tags": ["anna", "sla:ack", "sla:resolve", "sla:anna"],
            "linked_cases": ["case-2"],
            "state_changed_at": T0,
        })
    }

    fn erased_case(last_entry: &str) -> Value {
        json!({
            "dedup_key": "",
            "trigger": erased_detection("ssh-brute-force", "SSH brute force"),
            "transcript": [
                { "at": T0, "actor": "tool:query_events", "detail": "[erased]", "entry_id": "" },
                { "at": T0, "actor": "analyst:bo", "detail": "[erased]", "entry_id": "note-1" },
                { "at": T1, "actor": "system", "detail": last_entry, "entry_id": "" },
            ],
            "verdict": {
                "disposition": "malicious",
                "severity": 9,
                "confidence": 0.5,
                "rationale": "[erased]",
                "proposed_action": "[erased]",
            },
            "tags": ["sla:ack", "sla:resolve"],
        })
    }

    fn redact_case(case: &mut Case) {
        case.redact("erase-1", T1.parse().unwrap());
    }

    #[test]
    fn a_closed_case_is_emptied_and_keeps_its_times() {
        let expected = erased_case("Erasure erase-1 emptied this case.");
        check(redact_case, case("closed"), expected);
    }

    #[test]
    fn an_open_case_is_closed_as_well() {
        for (state, name) in [
            ("new", "New"),
            ("investigating", "Investigating"),
            ("triaged", "Triaged"),
            ("escalated", "Escalated"),
            ("needs_human", "NeedsHuman"),
        ] {
            let mut expected = erased_case(&format!(
                "Erasure erase-1 emptied this case. It was {name} and is closed now."
            ));
            expected["state"] = json!("closed");
            expected["state_changed_at"] = json!(T1);
            expected["updated_at"] = json!(T1);
            check(redact_case, case(state), expected);
        }
    }

    #[test]
    fn a_rule_keeps_its_name_unless_it_is_made_from_the_subject() {
        for (rule_id, title, expected_id, expected_title) in [
            ("garmr-risk-web", "Risk", "garmr-risk-[erased]", "Risk"),
            (
                "garmr-risk-user-anna",
                "Risk",
                "garmr-risk-[erased]",
                "Risk",
            ),
            (
                "garmr-freq-web-sshd",
                "Volume",
                "garmr-freq-[erased]",
                "Volume",
            ),
            (
                "garmr-source-silence-1f2e",
                "Silent",
                "garmr-source-silence-[erased]",
                "Silent",
            ),
            (
                "garmr-hunt-brute-1f2e",
                "Hunt: anna",
                "garmr-hunt-brute-1f2e",
                "[erased]",
            ),
            (
                "app-peer-deviation",
                "Actor uses anna",
                "app-peer-deviation",
                "[erased]",
            ),
            (
                "garmr-web-shell",
                "Web shell",
                "garmr-web-shell",
                "Web shell",
            ),
        ] {
            check(
                erase_detection,
                detection(rule_id, title),
                erased_detection(expected_id, expected_title),
            );
        }
    }

    #[test]
    fn a_record_keeps_who_when_and_what_was_decided() {
        let evidence = json!([{ "kind": "entity", "id": "web" }, { "kind": "case", "id": "" }]);
        let erased_evidence =
            json!([{ "kind": "entity", "id": "[erased]" }, { "kind": "case", "id": "" }]);

        check(
            AgentPrediction::redact,
            json!({
                "prediction_id": "p-1",
                "case_id": "case-1",
                "model": { "name": "m", "artifact_digest": "d" },
                "runtime": { "name": "r", "version": "1" },
                "prompt": { "name": "system", "version": "2", "digest": "d" },
                "toolset_digest": "d",
                "detector_versions": ["garmr-risk-web", "ssh-brute-force"],
                "evidence": evidence,
                "disposition": "malicious",
                "severity": 9,
                "model_confidence": 0.5,
                "calibrated_confidence": 0.25,
                "rationale": "anna",
                "proposed_actions": [{ "kind": "block anna", "arg": "203.0.113.7" }],
                "tokens": { "prompt": 1, "completion": 2, "total": 3 },
                "latency_ms": 4,
                "cost_micro_usd": 5,
                "stop_reason": "EndTurn",
                "schema": { "invalid": { "error": "anna" } },
                "lesson_set_version": "v1",
                "created_at": T0,
                "audit_id": "a-1",
            }),
            json!({
                "detector_versions": ["garmr-risk-[erased]", "ssh-brute-force"],
                "evidence": erased_evidence,
                "rationale": "[erased]",
                "proposed_actions": [{ "kind": "[erased]", "arg": "[erased]" }],
                "schema": { "invalid": { "error": "[erased]" } },
            }),
        );
        check(
            AnalystDecision::redact,
            json!({
                "decision_id": "d-1",
                "case_id": "case-1",
                "principal": "bo",
                "disposition": "malicious",
                "severity": 9,
                "reason_codes": ["anna"],
                "narrative": "anna",
                "accepted_evidence": evidence,
                "rejected_evidence": evidence,
                "prediction_correct": true,
                "important_evidence_missed": false,
                "proposed_action_justified": true,
                "supersedes": "d-0",
                "created_at": T0,
                "audit_id": "a-1",
            }),
            json!({
                "reason_codes": ["[erased]"],
                "narrative": "[erased]",
                "accepted_evidence": erased_evidence,
                "rejected_evidence": erased_evidence,
            }),
        );
        check(
            IncidentOutcome::redact,
            json!({
                "outcome_id": "o-1",
                "case_id": "case-1",
                "resolution": "contained",
                "source": "external_ir",
                "disposition": "malicious",
                "severity": 9,
                "narrative": "anna",
                "supersedes": "o-0",
                "created_at": T0,
                "audit_id": "a-1",
            }),
            json!({ "narrative": "[erased]" }),
        );
        check(
            FeedbackRecord::redact,
            json!({
                "feedback_id": "f-1",
                "case_id": "case-1",
                "prediction_id": "p-1",
                "principal": "bo",
                "label": "helpful",
                "note": "anna",
                "created_at": T0,
                "audit_id": "a-1",
            }),
            json!({ "note": "[erased]" }),
        );
        check(
            FalseNegativeRecord::redact,
            json!({
                "fn_id": "fn-1",
                "case_id": "case-1",
                "principal": "bo",
                "discovered_via": "anna",
                "disposition": "malicious",
                "severity": 9,
                "narrative": "anna",
                "evidence": evidence,
                "created_at": T0,
                "audit_id": "a-1",
            }),
            json!({
                "discovered_via": "[erased]",
                "narrative": "[erased]",
                "evidence": erased_evidence,
            }),
        );
        check(
            MistakeRecord::redact,
            json!({
                "mistake_id": "m-1",
                "case_id": "case-1",
                "principal": "bo",
                "category": "missed_evidence",
                "narrative": "anna",
                "created_at": T0,
                "audit_id": "a-1",
            }),
            json!({ "narrative": "[erased]" }),
        );
        check(
            ActionProposal::redact,
            json!({
                "id": "act-1",
                "kind": "block_ip",
                "arg": "203.0.113.7",
                "case_id": "case-1",
                "rationale": "anna",
                "state": "executed",
                "created_at": T0,
                "decided_at": T0,
                "executed_at": T0,
                "result": "blocked 203.0.113.7",
                "audit": [{ "at": T0, "actor": "human", "detail": "anna" }],
            }),
            json!({
                "arg": "[erased]",
                "rationale": "[erased]",
                "result": "[erased]",
                "audit": [{ "at": T0, "actor": "human", "detail": "[erased]" }],
            }),
        );
    }
}
