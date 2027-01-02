// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! A document somebody takes out of garmr: read on paper, attached to a mail, kept
//! in an archive. One description, written as HTML (to read and print) or Markdown
//! (to paste elsewhere).
//!
//! Much of what goes in comes out of logs, which is to say from whoever was able to
//! write to them. Every text is escaped here and nowhere else, and the HTML is
//! served with a policy that runs no script and loads nothing.

use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};

pub(super) enum Block {
    Heading(String),
    Text(String),
    /// Something the reader must not miss.
    Notice(String),
    Facts(Vec<(String, String)>),
    List(Vec<String>),
    /// Every row as long as the head.
    Table {
        head: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    /// Verbatim, as it stood in a log.
    Raw(String),
    Question(Question),
}

pub(super) struct Question {
    pub label: String,
    pub answer: Option<String>,
    /// What garmr has seen that bears on it, shown while there is no answer.
    pub offered: Vec<String>,
}

pub(super) struct Document {
    pub title: String,
    /// Used for the file name.
    pub name: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Html,
    Markdown,
}

impl Format {
    pub(super) fn parse(s: Option<&str>) -> Result<Self, String> {
        match s {
            None | Some("" | "html") => Ok(Self::Html),
            Some("markdown" | "md") => Ok(Self::Markdown),
            Some(other) => Err(format!("unknown format {other:?} — use html or markdown")),
        }
    }
}

const STYLE: &str = "\
:root{color-scheme:light}\
body{max-width:46rem;margin:2.5rem auto;padding:0 1.5rem;color:#1e1b18;background:#fff;\
font:11pt/1.5 Manrope,system-ui,'Segoe UI',sans-serif}\
h1{font-size:1.7rem;line-height:1.2;margin:0 0 1.2rem}\
h2{font-size:1.15rem;margin:2rem 0 .6rem;padding-bottom:.3rem;border-bottom:2px solid #25093a;break-after:avoid}\
h3{font-size:1rem;margin:1.2rem 0 .2rem;break-after:avoid}\
p{margin:.4rem 0;white-space:pre-line;overflow-wrap:anywhere}\
dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1.2rem;margin:.6rem 0}\
dt{color:#54504c}dd{margin:0;overflow-wrap:anywhere}\
pre{margin:.6rem 0;padding:.6rem .8rem;background:#f4f2f7;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.85em}\
li{margin:.2rem 0;overflow-wrap:anywhere}\
table{width:100%;border-collapse:collapse;margin:.8rem 0;font-size:.92em}\
th,td{text-align:left;vertical-align:top;padding:.3rem .8rem .3rem 0;border-bottom:1px solid #d9d4de;overflow-wrap:anywhere}\
th{color:#54504c;font-weight:600}tr{break-inside:avoid}\
.notice{padding:.6rem .8rem;border:1px solid #944f00}\
.q{break-inside:avoid}\
.open{color:#be1022;font-weight:600}\
.offered{color:#54504c}\
@media print{body{margin:0;max-width:none;padding:0}}";

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Text inside a Markdown paragraph: nothing in it is markup, and no line of it
/// starts anything. Escaped only where it would, so that it can be read as it is.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, line) in s.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let text = line.trim_start();
        out.push_str(&line[..line.len() - text.len()]);
        // "1." and "1)" start a list; the digits themselves cannot be escaped.
        let digits = text.chars().take_while(char::is_ascii_digit).count();
        for (at, c) in text.chars().enumerate() {
            let starts =
                (at == 0 && "#+-=".contains(c)) || (at == digits && digits > 0 && ".)".contains(c));
            if starts || "\\`*_[]<>|~".contains(c) {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out
}

/// The same where a line break would end what it stands in.
fn md_line(s: &str) -> String {
    md(s).replace(['\n', '\r'], " ")
}

impl Document {
    pub(super) fn html(&self) -> String {
        let mut body = String::new();
        for b in &self.blocks {
            match b {
                Block::Heading(t) => body += &format!("<h2>{}</h2>\n", escape(t)),
                Block::Text(t) => body += &format!("<p>{}</p>\n", escape(t)),
                Block::Notice(t) => body += &format!("<p class=\"notice\">{}</p>\n", escape(t)),
                Block::Facts(facts) => {
                    body += "<dl>\n";
                    for (k, v) in facts {
                        body += &format!("<dt>{}</dt><dd>{}</dd>\n", escape(k), escape(v));
                    }
                    body += "</dl>\n";
                }
                Block::List(items) => body += &html_list(items, ""),
                Block::Table { head, rows } => {
                    let row = |cells: &[String], tag: &str| {
                        let cells: String = cells
                            .iter()
                            .map(|c| format!("<{tag}>{}</{tag}>", escape(c)))
                            .collect();
                        format!("<tr>{cells}</tr>\n")
                    };
                    body += &format!("<table>\n<thead>{}</thead>\n<tbody>\n", row(head, "th"));
                    for r in rows {
                        body += &row(r, "td");
                    }
                    body += "</tbody>\n</table>\n";
                }
                Block::Raw(t) => body += &format!("<pre>{}</pre>\n", escape(t)),
                Block::Question(q) => {
                    body += &format!("<div class=\"q\">\n<h3>{}</h3>\n", escape(&q.label));
                    match &q.answer {
                        Some(a) => body += &format!("<p>{}</p>\n", escape(a)),
                        None => {
                            body += "<p class=\"open\">Not answered yet.</p>\n";
                            if !q.offered.is_empty() {
                                body += "<div class=\"offered\">What garmr has seen:</div>\n";
                                body += &html_list(&q.offered, " class=\"offered\"");
                            }
                        }
                    }
                    body += "</div>\n";
                }
            }
        }
        format!(
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
             <h1>{title}</h1>\n{body}</body>\n</html>\n",
            title = escape(&self.title),
        )
    }

    pub(super) fn markdown(&self) -> String {
        let mut out = format!("# {}\n", md_line(&self.title));
        for b in &self.blocks {
            out.push('\n');
            match b {
                Block::Heading(t) => out += &format!("## {}\n", md_line(t)),
                Block::Text(t) => out += &format!("{}\n", md(t)),
                Block::Notice(t) => out += &format!("> {}\n", md(t).replace('\n', "\n> ")),
                Block::Facts(facts) => {
                    for (k, v) in facts {
                        out += &format!("- {}: {}\n", md_line(k), md_line(v));
                    }
                }
                Block::List(items) => out += &md_list(items),
                Block::Table { head, rows } => {
                    let row = |cells: &[String]| {
                        let cells: Vec<String> = cells.iter().map(|c| md_line(c)).collect();
                        format!("| {} |\n", cells.join(" | "))
                    };
                    out += &row(head);
                    out += &format!("|{}\n", " --- |".repeat(head.len()));
                    for r in rows {
                        out += &row(r);
                    }
                }
                Block::Raw(t) => {
                    // Longer than any fence inside, so the text cannot end it.
                    let longest = t.split(|c| c != '`').map(str::len).max().unwrap_or(0);
                    let fence = "`".repeat(longest.max(2) + 1);
                    out += &format!("{fence}\n{t}\n{fence}\n");
                }
                Block::Question(q) => {
                    out += &format!("### {}\n\n", md_line(&q.label));
                    match &q.answer {
                        Some(a) => out += &format!("{}\n", md(a)),
                        None => {
                            out += "**Not answered yet.**\n";
                            if !q.offered.is_empty() {
                                out +=
                                    &format!("\nWhat garmr has seen:\n\n{}", md_list(&q.offered));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub(super) fn respond(&self, format: Format) -> Response {
        let (body, kind, extension) = match format {
            Format::Html => (self.html(), "text/html; charset=utf-8", "html"),
            Format::Markdown => (self.markdown(), "text/markdown; charset=utf-8", "md"),
        };
        let name: String = self
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        // HTML opens in the browser, where it is read and printed; the rest is a
        // file.
        let place = match format {
            Format::Html => "inline",
            Format::Markdown => "attachment",
        };
        let mut r = body.into_response();
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; \
                 base-uri 'none'; form-action 'none'",
            ),
        );
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Ok(v) =
            HeaderValue::from_str(&format!("{place}; filename=\"garmr-{name}.{extension}\""))
        {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
        r
    }
}

fn html_list(items: &[String], attributes: &str) -> String {
    let mut out = format!("<ul{attributes}>\n");
    for i in items {
        out += &format!("<li>{}</li>\n", escape(i));
    }
    out + "</ul>\n"
}

fn md_list(items: &[String]) -> String {
    items
        .iter()
        .map(|i| format!("- {}\n", md(i).replace('\n', " ")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTILE: &str = "</pre><script>alert(1)</script>\n```\n# owned [x](javascript:1) & \"q\"";

    fn hostile() -> Document {
        let t = || HOSTILE.to_string();
        Document {
            title: t(),
            name: "x\"; a=\"../../b".into(),
            blocks: vec![
                Block::Heading(t()),
                Block::Text(t()),
                Block::Notice(t()),
                Block::Facts(vec![(t(), t())]),
                Block::List(vec![t()]),
                Block::Table {
                    head: vec![t(), t()],
                    rows: vec![vec![t(), t()]],
                },
                Block::Raw(t()),
                Block::Question(Question {
                    label: t(),
                    answer: None,
                    offered: vec![t()],
                }),
                Block::Question(Question {
                    label: t(),
                    answer: Some(t()),
                    offered: vec![],
                }),
            ],
        }
    }

    #[test]
    fn no_log_line_becomes_markup() {
        let html = hostile().html();
        assert!(!html.contains("<script"), "{html}");
        assert_eq!(html.matches("</pre>").count(), 1, "only the one it closes");
        let all = hostile().markdown();
        // Inside the fence everything is text, and a fence of three does not end it.
        let parts: Vec<&str> = all.split("\n````\n").collect();
        assert_eq!(parts.len(), 3, "{all}");
        let text = format!("{}\n{}", parts[0], parts[2]);
        let unescaped = text.replace("\\]", "").replace("\\[", "");
        assert!(!unescaped.contains(['[', ']']), "no link: {text}");
        for line in text.lines().filter(|l| l.starts_with('#')) {
            assert!(
                line.starts_with("# \\<")
                    || line.starts_with("## \\<")
                    || line.starts_with("### \\<"),
                "{line}"
            );
        }
    }

    #[test]
    fn markdown_is_escaped_only_where_it_would_mean_something() {
        for (text, out) in [
            ("2026-11-02 at web-1 (sshd).", "2026-11-02 at web-1 (sshd)."),
            ("- a\n# b\n  1. c\n2) d", "\\- a\n\\# b\n  1\\. c\n2\\) d"),
            ("*a* _b_ [c](d) <e>", "\\*a\\* \\_b\\_ \\[c\\](d) \\<e\\>"),
            ("a\n===", "a\n\\==="),
        ] {
            assert_eq!(md(text), out);
        }
    }

    #[test]
    fn the_answer_cannot_steer_the_browser() {
        let r = hostile().respond(Format::Html);
        let h = |n: header::HeaderName| r.headers()[n].to_str().unwrap().to_string();
        assert!(h(header::CONTENT_SECURITY_POLICY).starts_with("default-src 'none'"));
        assert_eq!(h(header::X_CONTENT_TYPE_OPTIONS), "nosniff");
        let name = h(header::CONTENT_DISPOSITION);
        assert!(name.ends_with(".html\"") && !name.contains(".."), "{name}");
        assert_eq!(name.matches('"').count(), 2, "{name}");
    }
}
