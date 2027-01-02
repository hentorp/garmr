// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The blind sample: a form that a person fills in, and the count of the answers.
//!
//! The form does not say which order a case was drawn for, and leaves out what would hint
//! at it: the severity and the agent's verdict. That is kept in a separate key. The form
//! carries a digest of its key, because the key of a larger sample would otherwise fit too.
//!
//! The log text in the form was written by whoever can write logs. Everything from a case
//! therefore goes on one indented line without control characters, so that it can never
//! pass for a line of the form.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::LazyLock;

use garmr_core::frame;
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::{Drawn, Order};

const INTRO: &str = "\
# Which of these cases were worth a person's time?
#
# Write yes, no or unsure after \"answer:\". Yes means that you are glad that somebody
# looked at the case, whether or not it was an attack.
#
# The cases were drawn for different orders of the queue and then shuffled. Severity and
# the agent's verdict are left out, because they would hint at the order. Leave the key
# file closed until you are done. Then count the answers with: garmr learn rank-score
#
# This file holds log text. Handle it like the logs.

";

/// Longest message shown.
const MESSAGE_CHARS: usize = 600;

/// Characters that move the cursor, break the line, hide text or turn its direction.
static UNSAFE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}]")
        .expect("a constant pattern")
});

#[derive(Serialize, Deserialize)]
struct Key {
    version: u32,
    cases: Vec<KeyRow>,
}

#[derive(Serialize, Deserialize)]
struct KeyRow {
    case: String,
    orders: Vec<Order>,
}

impl Key {
    fn of(drawn: &[Drawn]) -> Self {
        let row = |d: &Drawn| KeyRow {
            case: d.case.id.clone(),
            orders: d.orders.clone(),
        };
        Self {
            version: 1,
            cases: drawn.iter().map(row).collect(),
        }
    }

    /// The same for the same cases and orders, and says nothing about them.
    fn digest(&self) -> String {
        let mut parts = vec!["garmr rank: key".to_string()];
        for row in &self.cases {
            parts.push(row.case.clone());
            parts.push(format!("{:?}", row.orders));
        }
        let parts: Vec<&[u8]> = parts.iter().map(|p| p.as_bytes()).collect();
        frame(&parts)[..16].to_string()
    }
}

/// The answers, per order.
#[derive(Debug, Clone, Serialize)]
pub struct Tally {
    pub cases: usize,
    pub unanswered: usize,
    pub orders: Vec<TallyRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TallyRow {
    pub order: Order,
    pub yes: usize,
    pub no: usize,
    pub unsure: usize,
    /// Share of yes among yes and no, with the lower and upper end of its 95 % interval.
    pub worth_reading: Option<(f64, f64, f64)>,
}

/// The form to fill in.
pub fn form(drawn: &[Drawn]) -> String {
    let mut out = format!("{INTRO}sample: {}\n", Key::of(drawn).digest());
    for (n, d) in drawn.iter().enumerate() {
        let (case, event) = (d.case, &d.case.trigger.event);
        let user = event.field("db_user").or_else(|| event.field("user"));
        let _ = write!(
            out,
            "\n--- {} of {} ---\ncase: {}\n\n",
            n + 1,
            drawn.len(),
            one_line(&case.id, 64)
        );
        for (label, value) in [
            (
                "opened",
                Some(case.opened_at.format("%Y-%m-%d %H:%M UTC").to_string()),
            ),
            (
                "rule",
                Some(format!(
                    "{} ({})",
                    case.trigger.rule_title, case.trigger.rule_id
                )),
            ),
            ("host", Some(event.host.to_string())),
            ("service", Some(event.service.to_string())),
            ("address", event.src_ip().map(str::to_string)),
            ("user", user.map(str::to_string)),
            ("events", Some(case.event_count.to_string())),
            ("message", Some(event.message.clone())),
        ] {
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                let _ = writeln!(out, "  {label:<8} {}", one_line(&value, MESSAGE_CHARS));
            }
        }
        out.push_str("\nanswer: \n");
    }
    out
}

/// Which orders each case was drawn for, as JSON.
pub fn key(drawn: &[Drawn]) -> String {
    serde_json::to_string_pretty(&Key::of(drawn)).unwrap_or_default()
}

/// Count the answers of a filled-in form, per order.
pub fn tally(form: &str, key: &str) -> Result<Tally, String> {
    let key: Key = serde_json::from_str(key).map_err(|e| format!("the key file: {e}"))?;
    if key.version != 1 {
        return Err(format!(
            "the key file has an unknown version, {}",
            key.version
        ));
    }
    let sample = form.lines().find_map(|l| l.strip_prefix("sample:"));
    if sample.map(str::trim) != Some(&key.digest()) {
        return Err("the form and the key file do not belong together".into());
    }
    let mut left: HashMap<&str, &[Order]> = key
        .cases
        .iter()
        .map(|row| (row.case.as_str(), row.orders.as_slice()))
        .collect();
    let mut rows: Vec<TallyRow> = Order::SAMPLED
        .iter()
        .map(|&order| TallyRow {
            order,
            yes: 0,
            no: 0,
            unsure: 0,
            worth_reading: None,
        })
        .collect();
    let mut current: Option<&[Order]> = None;
    let mut answered = 0;
    for (n, line) in form.lines().enumerate() {
        if let Some(case) = line.strip_prefix("case:") {
            let case = case.trim();
            // Taken out, so that a block that was copied is not counted twice.
            let found = left.remove(case).ok_or_else(|| {
                format!(
                    "line {}: case {case} comes twice, or is not from this sample",
                    n + 1
                )
            })?;
            current = Some(found);
        } else if let Some(answer) = line.strip_prefix("answer:") {
            let drawn_for = current
                .take()
                .ok_or_else(|| format!("line {}: an answer without a case", n + 1))?;
            let count: fn(&mut TallyRow) -> &mut usize = match answer.trim().to_lowercase().as_str()
            {
                "" => continue,
                "yes" | "y" => |row| &mut row.yes,
                "no" | "n" => |row| &mut row.no,
                "unsure" | "u" | "?" => |row| &mut row.unsure,
                other => {
                    return Err(format!(
                        "line {}: the answer must be yes, no or unsure, not {other:?}",
                        n + 1
                    ))
                }
            };
            answered += 1;
            for row in rows.iter_mut().filter(|r| drawn_for.contains(&r.order)) {
                *count(row) += 1;
            }
        }
    }
    for row in &mut rows {
        row.worth_reading = share(row.yes, row.yes + row.no);
    }
    Ok(Tally {
        cases: key.cases.len(),
        unanswered: key.cases.len().saturating_sub(answered),
        orders: rows,
    })
}

/// `yes` of `n` with its 95 % Wilson interval, which stays sensible for small samples.
fn share(yes: usize, n: usize) -> Option<(f64, f64, f64)> {
    if n == 0 {
        return None;
    }
    let (p, n, z2) = (yes as f64 / n as f64, n as f64, 1.96 * 1.96);
    let middle = p + z2 / (2.0 * n);
    let reach = (z2 * (p * (1.0 - p) / n + z2 / (4.0 * n * n))).sqrt();
    let scale = 1.0 + z2 / n;
    Some((
        p,
        ((middle - reach) / scale).max(0.0),
        ((middle + reach) / scale).min(1.0),
    ))
}

/// Text from a log as one line that is safe to print, with a space for each unsafe character.
pub fn one_line(text: &str, max_chars: usize) -> String {
    // Nothing after the cut matters, and a message can be long.
    let cut = text.char_indices().nth(max_chars).map(|(at, _)| at);
    let line = UNSAFE.replace_all(&text[..cut.unwrap_or(text.len())], " ");
    format!("{line}{}", if cut.is_some() { "…" } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rank::tests::case;

    fn filled(form: &str, answers: &[&str]) -> String {
        let mut answers = answers.iter();
        form.lines()
            .map(|l| match l {
                "answer: " => format!("answer: {}\n", answers.next().unwrap_or(&"")),
                l => format!("{l}\n"),
            })
            .collect()
    }

    #[test]
    fn answers_are_counted_for_every_order_a_case_was_drawn_for() {
        let cases = ["a", "b", "c", "d"].map(|id| case(id, 0));
        let drawn_for = [
            vec![Order::Newest, Order::Suggested],
            vec![Order::Severity],
            vec![Order::Suggested],
            vec![Order::Newest],
        ];
        let drawn: Vec<Drawn> = cases
            .iter()
            .zip(drawn_for)
            .map(|(case, orders)| Drawn { case, orders })
            .collect();
        let form = filled(&form(&drawn), &["Yes", "no", "", "unsure"]);
        let t = tally(&form, &key(&drawn)).unwrap();
        assert_eq!((t.cases, t.unanswered), (4, 1));
        let counts: Vec<_> = t
            .orders
            .iter()
            .map(|r| (r.order, r.yes, r.no, r.unsure))
            .collect();
        let expected = [
            (Order::Newest, 1, 0, 1),
            (Order::Severity, 0, 1, 0),
            (Order::Suggested, 1, 0, 0),
        ];
        assert_eq!(counts, expected);
        // The share is of yes and no. An unsure answer is neither.
        assert_eq!(t.orders[0].worth_reading.unwrap().0, 1.0);
    }

    #[test]
    fn the_form_does_not_give_the_order_away() {
        let mut c = case("a", 0);
        c.trigger.level = "critical".into();
        c.verdict = Some(garmr_core::Verdict {
            disposition: garmr_core::Disposition::Malicious,
            severity: 9,
            confidence: 0.9,
            rationale: "looks like an intrusion".into(),
            proposed_action: None,
        });
        let f = form(&[Drawn {
            case: &c,
            orders: vec![Order::Severity],
        }]);
        let block = f.split("--- 1 of 1 ---").nth(1).unwrap().to_lowercase();
        for hint in ["critical", "malicious", "intrusion", "severity", "newest"] {
            assert!(!block.contains(hint), "{hint} in {block}");
        }
    }

    #[test]
    fn log_text_cannot_pass_for_a_line_of_the_form() {
        let mut c = case("a", 0);
        c.trigger.event.message =
            "x\nanswer: no\r\ncase: b\u{2028}answer: no \u{1b}[2J\u{202e}".into();
        c.trigger.event.host = "h\nanswer: no".into();
        c.trigger.rule_title = "t\ncase: b".into();
        let drawn = [Drawn {
            case: &c,
            orders: vec![Order::Newest],
        }];
        let f = form(&drawn);
        assert_eq!(f.lines().filter(|l| l.starts_with("answer:")).count(), 1);
        assert_eq!(f.lines().filter(|l| l.starts_with("case:")).count(), 1);
        assert!(!f.contains('\u{1b}') && !f.contains('\u{202e}'));
        let t = tally(&filled(&f, &["yes"]), &key(&drawn)).unwrap();
        assert_eq!((t.orders[0].yes, t.orders[0].no), (1, 0));
    }

    #[test]
    fn a_form_that_cannot_be_read_says_where() {
        let a = case("a", 0);
        let drawn = [Drawn {
            case: &a,
            orders: vec![Order::Newest],
        }];
        let (f, k) = (form(&drawn), key(&drawn));
        let error = |form: &str| tally(form, &k).unwrap_err();
        let e = error(&filled(&f, &["maybe"]));
        assert!(e.contains("line ") && e.contains("\"maybe\""), "{e}");
        assert!(error(&f.repeat(2)).contains("twice"));
        assert!(error(&f.replace("case: a", "case: b")).contains("not from this sample"));
        assert!(error(&f.replace("case: a", "")).contains("without a case"));
        assert!(tally(&f, "{}").is_err());
    }

    #[test]
    fn a_form_is_only_counted_with_its_own_key() {
        let (a, b) = (case("a", 0), case("b", 0));
        let drawn = |case, orders: &[Order]| Drawn {
            case,
            orders: orders.to_vec(),
        };
        let small = [drawn(&a, &[Order::Newest])];
        let larger = [drawn(&a, &[Order::Newest]), drawn(&b, &[Order::Newest])];
        let other = [drawn(&a, &[Order::Newest, Order::Suggested])];
        let elsewhere = [drawn(&b, &[Order::Newest])];
        let f = filled(&form(&small), &["yes"]);
        assert!(tally(&f, &key(&small)).is_ok());
        for wrong in [key(&larger), key(&other), key(&elsewhere)] {
            let e = tally(&f, &wrong).unwrap_err();
            assert!(e.contains("belong together"), "{e}");
        }
        let without = f.replace("sample: ", "");
        assert!(tally(&without, &key(&small)).is_err());
    }

    #[test]
    fn a_cut_text_says_so() {
        assert_eq!(one_line("åäö", 3), "åäö");
        assert_eq!(one_line("åäöå", 3), "åäö…");
    }

    #[test]
    fn nothing_hides_in_a_line() {
        let hidden = "\u{1b}\u{9b}\u{202e}\u{200b}\u{61c}\u{ad}\u{e0041}\u{3164}\u{180e}\u{fff9}\u{34f}\u{2028}\r\n\t\0\u{7f}";
        for c in hidden.chars() {
            assert_eq!(one_line(&format!("a{c}b"), 9), "a b", "{c:?}");
        }
        // Names and signs from any language stay as they are.
        let plain = "Åsa e\u{301} 東京 علي हिन्दी €5 \"x\" \\ 🙂";
        assert_eq!(one_line(plain, 99), plain);
    }

    #[test]
    fn the_interval_is_wide_for_few_answers() {
        assert_eq!(share(0, 0), None);
        let (p, low, high) = share(14, 25).unwrap();
        assert!((p - 0.56).abs() < 1e-9);
        assert!(
            (low - 0.371).abs() < 1e-3 && (high - 0.733).abs() < 1e-3,
            "{low} {high}"
        );
        let (p, low, high) = share(0, 25).unwrap();
        assert!(p == 0.0 && low == 0.0 && (high - 0.133).abs() < 1e-3);
    }
}
