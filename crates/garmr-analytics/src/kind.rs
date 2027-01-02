// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What kind of case is this? Its rule, and its message with everything that names
//! one person, machine or moment taken out.
//!
//! Two cases of the same kind must get the same text, or the counts see nothing but
//! new things. [`templatize`] takes care of numbers, addresses and ids. It leaves
//! names in, so they are masked here first: a new user is not a new kind of event.

use std::sync::LazyLock;

use garmr_core::{Case, Event};
use regex::{Captures, Regex};

use crate::templatize;

/// Rule ids that garmr builds for one finding, host or user, so that no two are alike.
/// Counted as they are, every such case would be the rarest of all.
const BUILT_IDS: [&str; 6] = [
    "garmr-anomaly-new-template-",
    "garmr-freq-",
    "garmr-hunt-",
    "garmr-risk-user-",
    "garmr-risk-",
    "garmr-source-silence-",
];

/// Accounts that mean the same on every machine. What they do is part of what happened.
const BUILT_IN_ACCOUNTS: [&str; 6] = [
    "root",
    "administrator",
    "system",
    "nobody",
    "postgres",
    "www-data",
];

/// A message can be 100 KB of JSON. What happened is near the start.
const READ_CHARS: usize = 4096;
/// The masked text is cut here, as in the test the order was measured with.
const KEEP_CHARS: usize = 400;

/// Mail addresses, domains, and the names of months and weekdays. The endings are
/// listed, because `backup.sh` is a file and says what happened.
static MOVING_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?P<mail>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)",
        r"|(?P<domain>\b(?:[\w-]+\.)+(?:com|org|net|info|biz|io|dev|app|cloud|local|internal",
        r"|intranet|lan|arpa|eu|se|no|dk|fi|de|at|ch|nl|be|fr|es|it|uk|us|ca|ru|cn|co|me|tv)\b)",
        r"|(?P<date>\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec",
        r"|mon|tue|wed|thu|fri|sat|sun)\b)",
    ))
    .expect("a constant pattern")
});

/// The rule to count a case under, and its masked text.
pub fn kind(case: &Case) -> (&str, String) {
    let id = case.trigger.rule_id.as_str();
    match detector(id) {
        // The text of these is new by definition, so it must not count as rare.
        Some(detector) => (detector, String::new()),
        None => (id, masked(&case.trigger.event)),
    }
}

/// The detector behind a rule id that is unique by design.
fn detector(id: &str) -> Option<&str> {
    let prefix = BUILT_IDS.iter().find(|p| id.starts_with(**p))?;
    if *prefix == "garmr-hunt-" {
        // `garmr-hunt-<hunt>-<finding>`: each hunt is a rule of its own.
        return id.rsplit_once('-').map(|(hunt, _)| hunt);
    }
    Some(&id[..prefix.len()])
}

fn masked(event: &Event) -> String {
    let message: String = event.message.chars().take(READ_CHARS).collect();
    let mut text = message.to_lowercase();
    for (name, with) in names(event) {
        text = replace_word(&text, &name, with);
    }
    let text = MOVING_WORDS.replace_all(&text, |c: &Captures| {
        if c.name("mail").is_some() {
            "<mail>"
        } else if c.name("domain").is_some() {
            "<domain>"
        } else {
            "<date>"
        }
    });
    templatize(&text).text.chars().take(KEEP_CHARS).collect()
}

/// What stands in for the value of a field that says who, where or which one. `None`
/// for all other fields: what they hold is part of what happened.
fn stand_in(key: &str, value: &str) -> Option<&'static str> {
    let key = key.to_ascii_lowercase();
    // `target_user` and `user_name` name somebody as much as `user` does.
    let named = key.strip_suffix("_name").unwrap_or(&key);
    Some(
        match named.rsplit(['_', '.', '-']).next().unwrap_or(named) {
            "user" | "username" | "account" | "principal" | "person" | "actor" | "identity" => {
                "<name>"
            }
            "host" | "hostname" | "computer" | "workstation" | "fqdn" | "peer" | "addr" => "<host>",
            "ip" => "<IP>",
            "email" => "<mail>",
            "domain" | "dns" => "<domain>",
            _ => match key.as_str() {
                "ticket_ref" | "community_id" | "trace_id" | "session_id" | "request_id"
                | "transaction_id" | "correlation_id" | "record_id" => "<id>",
                // In some feeds this is the name of what happened, such as `New-InboxRule`.
                "event_id" if value.contains(|c: char| c.is_ascii_digit()) => "<id>",
                _ => return None,
            },
        },
    )
}

/// The names the event itself carries, longest first, so that `web` does not break up
/// `web-01` before that is masked.
fn names(event: &Event) -> Vec<(String, &'static str)> {
    let mut names = Vec::new();
    let mut add = |name: &str, with: &'static str| {
        let name = name.trim().to_lowercase();
        if with == "<host>" {
            // `web-01.example.com` is also called `web-01`, but 10.35.32.1 is not called 10.
            let short = name.split_once('.').map(|(short, _)| short);
            if let Some(short) =
                short.filter(|s| s.contains(char::is_alphabetic) && !s.contains(':'))
            {
                names.push((short.to_string(), with));
            }
        }
        names.push((name, with));
    };
    add(&event.host, "<host>");
    for (key, value) in &event.fields {
        if let Some(with) = stand_in(key, value) {
            add(value, with);
        }
    }
    names.retain(|(n, _)| n.chars().count() > 1 && !BUILT_IN_ACCOUNTS.contains(&n.as_str()));
    names.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
    names
}

/// Replace `name` wherever it stands as a word of its own.
fn replace_word(text: &str, name: &str, with: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(name) {
        let after = &rest[at + name.len()..];
        out.push_str(&rest[..at]);
        let part_of_a_word = out.chars().next_back().is_some_and(char::is_alphanumeric)
            || after.chars().next().is_some_and(char::is_alphanumeric);
        out.push_str(if part_of_a_word { name } else { with });
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use garmr_core::Detection;

    fn case(rule: &str, message: &str, host: &str, fields: &[(&str, &str)]) -> Case {
        let at = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        Case::open(Detection {
            rule_id: rule.into(),
            rule_title: rule.into(),
            level: "medium".into(),
            attack: vec![],
            event: Event {
                ts: at,
                host: host.into(),
                service: "s".into(),
                source: "src".into(),
                environment: "test".into(),
                severity: "info".into(),
                log_type: "system".into(),
                message: message.into(),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            },
            observed_at: at,
            realert_secs: None,
        })
    }

    fn text(message: &str, host: &str, fields: &[(&str, &str)]) -> String {
        kind(&case("r", message, host, fields)).1
    }

    #[test]
    fn a_new_name_is_not_a_new_kind_of_case() {
        let login = |user: &str, host: &str, ip: &str| {
            text(
                &format!("Jan  5 03:12:11 {host} sshd[812]: Accepted password for {user} from {ip} port 4022"),
                host,
                &[("user", user), ("src_ip", ip)],
            )
        };
        let one = login("alice", "web-01.example.com", "10.0.0.9");
        assert_eq!(one, login("Bob.Svensson", "db7", "203.0.113.7"));
        assert_eq!(one, login("carol", "web-01.example.com", "2001:db8::7"));
        // An account that is the same everywhere says something about what happened.
        assert_ne!(one, login("root", "web-01.example.com", "10.0.0.9"));
    }

    #[test]
    fn a_field_names_somebody_whatever_comes_before_the_word() {
        let t = |field: &str, value: &str| {
            text(&format!("session of {value} ended"), "h", &[(field, value)])
        };
        for field in ["user", "target_user", "User", "client.user", "actor_name"] {
            assert_eq!(t(field, "ann"), "session of <name> ended", "{field}");
        }
        assert_eq!(t("src_host", "db7.lab"), "session of <host> ended");
        assert_eq!(t("client_addr", "10.0.0.9"), "session of <host> ended");
        assert_eq!(t("event_id", "evt-7q"), "session of <id> ended");
        // The program that ran is not a name: it is what the case is about.
        for field in [
            "process",
            "process_name",
            "cmdline",
            "user_agent",
            "event_id",
        ] {
            assert_eq!(t(field, "ann"), "session of ann ended", "{field}");
        }
    }

    #[test]
    fn mail_domains_and_dates_go_but_file_names_stay() {
        let a = text(
            "Mon 02 Mar: mail to ann@example.com via mx1.example.org",
            "h",
            &[],
        );
        let b = text(
            "Fri 13 Nov: mail to bo.ek@test.se via relay.test.net",
            "h",
            &[],
        );
        assert_eq!(a, b);
        let a = text("ran /tmp/backup.sh", "h", &[]);
        let b = text("ran /tmp/evil.sh", "h", &[]);
        assert_ne!(a, b);
    }

    #[test]
    fn a_name_is_only_masked_as_a_whole_word() {
        assert_eq!(
            replace_word("al alice al-1 (al)", "al", "_"),
            "_ alice _-1 (_)"
        );
        assert_eq!(replace_word("alal al", "al", "_"), "alal _");
        // The longer name is masked before the shorter one can break it up.
        let t = text("web-01 says web is down", "web-01", &[("user", "web")]);
        assert_eq!(t, "<host> says <name> is down");
    }

    #[test]
    fn ids_that_are_unique_by_design_count_as_one_rule() {
        let rule = |id: &str| {
            let c = case(id, "something happened", "h", &[]);
            let (rule, text) = kind(&c);
            (rule.to_string(), text.is_empty())
        };
        let new = rule("garmr-anomaly-new-template-0011223344556677");
        assert_eq!(new, rule("garmr-anomaly-new-template-8899aabbccddeeff"));
        assert!(new.1, "the text of a new template is new by definition");
        assert_eq!(
            rule("garmr-freq-web01-sshd"),
            rule("garmr-freq-db-postgres")
        );
        assert_eq!(rule("garmr-risk-web01"), rule("garmr-risk-db"));
        assert_ne!(rule("garmr-risk-web01"), rule("garmr-risk-user-ann"));
        assert_eq!(
            rule("garmr-hunt-beacon-00c0ffee"),
            rule("garmr-hunt-beacon-deadbeef")
        );
        assert_ne!(
            rule("garmr-hunt-beacon-00c0ffee"),
            rule("garmr-hunt-lateral-00c0ffee")
        );
        // An ordinary rule is itself, and its text counts.
        assert_eq!(
            rule("garmr-ssh-failed-password").0,
            "garmr-ssh-failed-password"
        );
        assert!(!rule("garmr-ssh-failed-password").1);
    }

    #[test]
    fn a_host_that_is_an_address_has_no_short_name() {
        // With a port, and as an IPv4 address inside an IPv6 one, too.
        for (host, kind) in [
            ("10.35.32.1", ""),
            ("10.35.32.1:514", ""),
            ("::ffff:10.35.32.1", "::ffff:"),
        ] {
            let t = |message: &str| text(message, host, &[]);
            let dropped = |address: &str| t(&format!("{host} dropped {kind}{address}"));
            assert_eq!(dropped("10.20.30.40"), dropped("192.0.2.7"), "{host}");
            assert_eq!(t(&format!("seen from {host}")), "seen from <host>");
        }
        let t = text("3com is down", "3com.example.net", &[]);
        assert_eq!(t, "<host> is down");
    }

    #[test]
    fn a_huge_message_is_cut_between_characters() {
        let t = text(&"å€ ".repeat(50_000), "h", &[]);
        assert_eq!(t.chars().count(), KEEP_CHARS);
    }
}
