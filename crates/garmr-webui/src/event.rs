// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What an event is about: who did it, from where and to which machine.
//!
//! Ten investigations from the same rule look alike until they say who and where,
//! so the board, the queue and the case page all ask here and give one answer.
//! What a parser extracted stands in `fields`; only the host, the service and the
//! message are on the event itself.

use serde_json::Value;

use crate::api;

/// One value of an event, whether it stands on the event or among its fields.
pub fn field(event: &Value, key: &str) -> String {
    let own = api::s(event, key);
    if !own.is_empty() {
        return own;
    }
    match event.get("fields").and_then(|f| f.get(key)) {
        Some(Value::String(v)) => v.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// The first of several names for the same thing that has a value.
fn first(event: &Value, keys: &[&str]) -> String {
    keys.iter()
        .map(|k| field(event, k))
        .find(|v| !v.is_empty())
        .unwrap_or_default()
}

/// The account behind the event.
pub fn user(event: &Value) -> String {
    first(event, &["db_user", "user", "actor"])
}

/// The address it came from.
pub fn source_address(event: &Value) -> String {
    first(event, &["src_ip", "client_addr"])
}

/// Who and where in a few words: "anna on db-1", "postgres from 198.51.100.23 on
/// db-1". Empty when the event names nobody and no machine.
pub fn who_where(event: &Value) -> String {
    let (who, from, host) = (user(event), source_address(event), api::s(event, "host"));
    let mut words: Vec<String> = Vec::new();
    match (who.is_empty(), from.is_empty()) {
        (false, false) => words.push(format!("{who} from {from}")),
        (false, true) => words.push(who),
        (true, false) => words.push(from),
        (true, true) => {}
    }
    if !host.is_empty() {
        words.push(if words.is_empty() {
            host
        } else {
            format!("on {host}")
        });
    }
    api::clean(&words.join(" "))
}

/// The name of the rule behind a case, in words when it has them.
pub fn rule_name(trigger: &Value) -> String {
    let title = api::s(trigger, "rule_title");
    api::clean(&if title.is_empty() {
        api::s(trigger, "rule_id")
    } else {
        title
    })
}

/// The same for a case as it stands in a list about a user or a machine.
pub fn case_name(case: &Value) -> String {
    let title = api::s(case, "title");
    api::clean(&if title.is_empty() {
        api::s(case, "rule")
    } else {
        title
    })
}

/// The message of an event, without what the page says anyway.
///
/// A correlation writes its own message: the rule's title, its ATT&CK ids, the
/// sentence that explains it, and the values that matched as JSON. Only the
/// sentence is news. A message from a real log is left as it came.
pub fn message(event: &Value, title: &str) -> String {
    let all = api::clean(&api::s(event, "message"));
    if api::s(event, "log_type") != "correlation" {
        return all;
    }
    let text = all.split(" | hit: ").next().unwrap_or(&all);
    let text = text.strip_prefix(title).unwrap_or(text).trim_start();
    let text = match text.strip_prefix('[').and_then(|t| t.split_once(']')) {
        Some((_, rest)) => rest,
        None => text,
    };
    text.trim_start_matches([' ', '—']).trim().to_string()
}

/// The fields of a message that is JSON.
fn fields_of(message: &str) -> Option<serde_json::Map<String, Value>> {
    if !message.trim_start().starts_with('{') {
        return None;
    }
    match serde_json::from_str(message) {
        Ok(Value::Object(fields)) => Some(fields),
        _ => None,
    }
}

/// The sentence a program wrote among the fields, if it wrote one.
fn sentence(fields: &serde_json::Map<String, Value>) -> Option<&str> {
    ["message", "msg", "MESSAGE", "log", "summary", "description"]
        .iter()
        .filter_map(|key| fields.get(*key).and_then(Value::as_str))
        .find(|said| !said.trim().is_empty())
}

/// Does [`line`] leave something out that is in the message?
pub fn line_hides(message: &str) -> bool {
    fields_of(message).is_some_and(|fields| {
        if sentence(&fields).is_some() {
            fields.len() > 1
        } else {
            // With nothing but these, the line is the whole message.
            let nested = |v: &Value| v.is_object() || v.is_array();
            fields.values().any(nested) && !fields.values().all(nested)
        }
    })
}

/// A log message as a line to read. Programs that log JSON hide the sentence in
/// one of its fields; without one, the values themselves say most.
pub fn line(message: &str) -> String {
    let Some(fields) = fields_of(message) else {
        return message.into();
    };
    if let Some(said) = sentence(&fields) {
        return said.into();
    }
    let values: Vec<String> = fields
        .iter()
        .filter_map(|(k, v)| match v {
            Value::String(s) if !s.is_empty() => Some(format!("{k} {s}")),
            Value::Number(n) => Some(format!("{k} {n}")),
            Value::Bool(b) => Some(format!("{k} {b}")),
            _ => None,
        })
        .collect();
    if values.is_empty() {
        message.into()
    } else {
        values.join(", ")
    }
}

/// One value that was read out of an event.
#[derive(Debug, PartialEq, Eq)]
pub struct Named {
    pub key: String,
    /// The key, as words.
    pub name: String,
    pub value: String,
}

/// The kind of thing a field names, when it is something with a page of its own.
pub fn entity_kind(key: &str) -> Option<&'static str> {
    match key {
        "db_user" | "user" | "actor" => Some("user"),
        "target_person" => Some("person"),
        "src_ip" | "client_addr" | "dst_ip" => Some("ip"),
        _ => None,
    }
}

/// The values that were read out of an event, named for people, in the order that
/// answers who, from where and what. The host has its own place on the page.
pub fn values(event: &Value) -> Vec<Named> {
    const LEAD: [&str; 6] = [
        "db_user",
        "user",
        "actor",
        "src_ip",
        "client_addr",
        "target_person",
    ];
    let Some(fields) = event.get("fields").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut keys: Vec<&String> = fields.keys().filter(|k| *k != "host").collect();
    keys.sort_by_key(|k| {
        (
            LEAD.iter().position(|l| l == k).unwrap_or(LEAD.len()),
            k.as_str(),
        )
    });
    keys.into_iter()
        .map(|k| Named {
            key: k.clone(),
            name: field_name(k),
            value: api::clean(&field(event, k)),
        })
        .filter(|v| !v.value.is_empty())
        .collect()
}

/// A field's name as words, also for the kind of thing a baseline is about.
pub fn field_name(key: &str) -> String {
    match key {
        "db_user" => "Database user".into(),
        "src_ip" | "client_addr" => "From address".into(),
        "dst_ip" => "To address".into(),
        "target_person" => "Person looked up".into(),
        other => crate::status::humanize(other),
    }
}

/// An ATT&CK label as it is written in the catalogue: "T1548.003" for a technique,
/// "Privilege escalation" for a tactic. With a technique comes the page that
/// explains it.
pub fn attack(tag: &str) -> (String, Option<String>) {
    let bare = tag.trim().trim_start_matches("attack.");
    let id = bare.to_ascii_uppercase();
    let digits = id.strip_prefix('T').unwrap_or("");
    let technique = !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit() || c == '.');
    if technique {
        let page = id.replace('.', "/");
        return (
            id,
            Some(format!("https://attack.mitre.org/techniques/{page}/")),
        );
    }
    (crate::status::humanize(bare), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_message_is_read_as_what_it_says() {
        assert_eq!(line("Failed password for root"), "Failed password for root");
        assert_eq!(
            line(r#"{"level":"warn","msg":"disk is full","at":1}"#),
            "disk is full"
        );
        assert_eq!(
            line(r#"{"actor":"anna","rows":12,"ok":true,"more":{"a":1}}"#),
            "actor anna, ok true, rows 12"
        );
        // Not JSON after all, or JSON with nothing to say: as it came.
        // The rest is offered only where there is a rest.
        assert!(line_hides(r#"{"level":"warn","msg":"disk is full"}"#));
        assert!(line_hides(r#"{"actor":"anna","more":{"a":1}}"#));
        for whole in [
            "Failed password for root",
            r#"{"actor":"anna","rows":12}"#,
            r#"{"msg":"disk is full"}"#,
            r#"{"a":{}}"#,
        ] {
            assert!(!line_hides(whole), "{whole}");
        }
        assert_eq!(line("{oops"), "{oops");
        assert_eq!(line(r#"{"a":{}}"#), r#"{"a":{}}"#);
    }
    use serde_json::json;

    /// The bug this module is here for: the API puts the user and the address in
    /// `fields`, and the case page looked for them on the event itself. Related
    /// entities then only ever named the host.
    #[test]
    fn a_value_is_found_among_the_fields() {
        let e = json!({ "host": "db-1", "fields": { "db_user": "anna", "lookups": 11 } });
        assert_eq!(field(&e, "host"), "db-1");
        assert_eq!(field(&e, "db_user"), "anna");
        assert_eq!(field(&e, "lookups"), "11");
        assert_eq!(field(&e, "src_ip"), "");
    }

    #[test]
    fn who_and_where_read_as_words() {
        let e = |fields: Value| json!({ "host": "db-1", "fields": fields });
        assert_eq!(who_where(&e(json!({ "db_user": "anna" }))), "anna on db-1");
        assert_eq!(
            who_where(&e(json!({ "user": "postgres", "src_ip": "198.51.100.23" }))),
            "postgres from 198.51.100.23 on db-1"
        );
        assert_eq!(
            who_where(&e(json!({ "src_ip": "203.0.113.7" }))),
            "203.0.113.7 on db-1"
        );
        assert_eq!(who_where(&e(json!({}))), "db-1");
        assert_eq!(who_where(&json!({})), "");
    }

    #[test]
    fn a_correlation_says_its_sentence_once() {
        let e = json!({
            "log_type": "correlation",
            "message": "Brute force followed by successful login [T1110->T1078] — The same \
                        source IP had repeated failed logins. | hit: {\"failures\":\"40\"}",
        });
        assert_eq!(
            message(&e, "Brute force followed by successful login"),
            "The same source IP had repeated failed logins."
        );
    }

    #[test]
    fn a_log_line_is_left_as_it_came() {
        let line = "[412] — Failed password for root | hit: nothing";
        let e = json!({ "log_type": "sshd", "message": line });
        assert_eq!(message(&e, "SSH failed password"), line);
    }

    #[test]
    fn values_lead_with_who_and_from_where() {
        let e = json!({ "host": "db-1", "fields": {
            "failures": "12", "host": "db-1", "src_ip": "203.0.113.7", "user": "root", "empty": ""
        }});
        let names: Vec<String> = values(&e).into_iter().map(|v| v.name).collect();
        assert_eq!(names, ["User", "From address", "Failures"]);
    }

    #[test]
    fn attack_labels_read_like_the_catalogue() {
        assert_eq!(attack("privilege_escalation").0, "Privilege escalation");
        assert_eq!(
            attack("credential-access"),
            ("Credential access".into(), None)
        );
        assert_eq!(
            attack("t1548.003"),
            (
                "T1548.003".into(),
                Some("https://attack.mitre.org/techniques/T1548/003/".into())
            )
        );
        // A word that starts with the letter is no technique.
        assert_eq!(attack("t"), ("T".into(), None));
    }
}
