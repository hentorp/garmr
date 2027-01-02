// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Cisco ASA / Firepower Threat Defense syslog: `%ASA-<level>-<id>: <text>`.
//!
//! Message texts are from Cisco's ASA syslog reference:
//! <https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog/syslog-messages-101001-to-199021.html>
//! (106023, 111008–111010, 113005–113019),
//! `…/syslog-messages-302003-to-342008.html` (302013, 302015),
//! `…/syslog-messages-602101-to-622102.html` (605004, 605005, 611101, 611102) and
//! `…/syslog-messages-715001-to-721019.html` (716038, 716039).
//!
//! Only those messages are mapped to fields. Every other `%ASA-` line is still
//! stored with its number, severity and host, and no address: a generic "first IP
//! is the source" would be wrong about half the time.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::{header, Fields, Parsed};

macro_rules! re {
    ($p:expr) => {{
        static R: LazyLock<Regex> = LazyLock::new(|| Regex::new($p).expect("static pattern"));
        &*R
    }};
}

pub(super) fn parse(line: &str) -> Option<Parsed> {
    let at = line.find("%ASA-").or_else(|| line.find("%FTD-"))?;
    let c = re!(r"^%(?:ASA|FTD)-(?:[a-z]+-)?([0-7])-(\d{6}): ?(.*)").captures(&line[at..])?;
    let header = header::parse(&line[..at])?;
    let (level, id, text) = (&c[1], &c[2], c[3].trim_end());

    let mut fields = Fields::default();
    fields.set("event_id", Some(id));
    read(id, text, &mut fields);

    Some(Parsed {
        ts: header.ts,
        host: header.host,
        service: "cisco-asa".into(),
        severity: Some(severity(level).into()),
        log_type: "firewall",
        message: Some(line.trim().to_string()),
        fields,
    })
}

/// Cisco's levels are the syslog ones; spelled as the syslog path spells them.
fn severity(level: &str) -> &'static str {
    match level {
        "0" => "sev_emerg",
        "1" => "sev_alert",
        "2" => "sev_crit",
        "3" => "sev_err",
        "4" => "sev_warning",
        "5" => "sev_notice",
        "7" => "sev_debug",
        _ => "sev_info",
    }
}

fn read(id: &str, text: &str, f: &mut Fields) {
    let get = |c: &Captures, k: &str| c.name(k).map(|m| m.as_str().to_string());
    match id {
        // Login denied|permitted from 10.0.0.9/51022 to inside:10.0.0.1/ssh for user "admin"
        "605004" | "605005" => {
            let Some(c) = re!(
                r#"^Login (?P<r>denied|permitted) from (?:(?P<src>\S+)/\d+ to [^:\s]+:(?P<dst>\S+)/(?P<svc>\S+)|serial to console) for user "(?P<u>[^"]*)""#
            )
            .captures(text) else {
                return;
            };
            let ok = &c["r"] == "permitted";
            f.class(
                "admin_login",
                "login",
                Some(if ok { "success" } else { "failure" }),
            );
            f.ip("src_ip", get(&c, "src"));
            f.ip("dst_ip", get(&c, "dst"));
            f.set("login_service", get(&c, "svc"));
            f.set("user", get(&c, "u"));
        }
        // User authentication failed: IP address: 10.0.0.9, Uname: admin
        // Accompanies 605004/605005 for the same attempt, so it carries its own
        // class — counting both would double every burst.
        "611101" | "611102" => {
            let Some(c) = re!(
                r"^User authentication (?P<r>succeeded|failed): IP(?: address)?\s?: (?P<src>[^,\s]+), Uname: (?P<u>\S+)"
            )
            .captures(text) else {
                return;
            };
            let ok = &c["r"] == "succeeded";
            f.class(
                "authentication",
                "authenticate",
                Some(if ok { "success" } else { "failure" }),
            );
            f.ip("src_ip", get(&c, "src"));
            f.set("user", get(&c, "u"));
        }
        // AAA user authentication Rejected : reason = … : server = … : user = bob : user IP = 203.0.113.9
        // Says WHO failed but not at what (VPN or management), so it is not
        // called either; the VPN correlation subtracts the management ones.
        "113005" | "113015" => {
            let Some(c) = re!(
                r"^AAA user authentication Rejected\s*: reason = (?P<why>.*?)\s*: (?:server = \S+|local database)\s*: user = (?P<u>.*?)(?:\s*: user IP = (?P<src>\S+))?\s*$"
            )
            .captures(text) else {
                return;
            };
            f.class("aaa_login", "authenticate", Some("failure"));
            f.set("reason", get(&c, "why"));
            f.set("user", get(&c, "u"));
            f.ip("src_ip", get(&c, "src"));
        }
        // User bob locked out on exceeding 3 successive failed authentication attempts
        "113006" => {
            let Some(c) = re!(r"^User (?P<u>\S+) locked out on exceeding").captures(text) else {
                return;
            };
            f.class("account_lockout", "lockout", None);
            f.set("user", get(&c, "u"));
        }
        // User 'admin', running 'CLI' from IP 10.0.0.9, executed 'no logging enable'
        "111010" => {
            let Some(c) = re!(
                r"^User '(?P<u>[^']*)', running '(?P<app>[^']*)' from IP (?P<src>\S+), executed '(?P<cmd>.*)'\s*$"
            )
            .captures(text) else {
                return;
            };
            f.class("config_change", "configure", Some("success"));
            f.set("user", get(&c, "u"));
            f.ip("src_ip", get(&c, "src"));
            f.set("config_command", get(&c, "cmd"));
        }
        // User 'admin' executed the 'configure terminal' command.  (111009: show commands)
        // Any command at all, so NOT a config change; 111010 is that.
        "111008" | "111009" => {
            let Some(c) =
                re!(r"^User '(?P<u>[^']*)' executed (?:the )?(?:cmd: )?'?(?P<cmd>.*?)'?(?: command)?\.?\s*$")
                    .captures(text)
            else {
                return;
            };
            f.class("admin_command", "execute", None);
            f.set("user", get(&c, "u"));
            f.set("config_command", get(&c, "cmd"));
        }
        // Group <VPN> User <bob> IP <203.0.113.9> Authentication: rejected, Session Type: WebVPN.
        "716038" | "716039" => {
            let Some(c) = re!(
                r"^Group <?(?P<g>[^<>]*?)>? User <?(?P<u>[^<>]*?)>? IP <?(?P<src>[0-9A-Fa-f:.]+)>? Authentication: (?P<r>successful|rejected)"
            )
            .captures(text) else {
                return;
            };
            let ok = &c["r"] == "successful";
            f.class(
                "vpn_login",
                "login",
                Some(if ok { "success" } else { "failure" }),
            );
            f.set("user", get(&c, "u"));
            f.ip("src_ip", get(&c, "src"));
            f.set("vpn_group", get(&c, "g"));
        }
        // Group = VPN, Username = bob, IP = 203.0.113.9, Session disconnected. …
        "113019" => {
            let Some(c) = re!(
                r"^Group = (?P<g>.*?), Username = (?P<u>.*?), IP = (?P<src>[^,\s]+), Session disconnected"
            )
            .captures(text) else {
                return;
            };
            f.class("vpn_logout", "disconnect", None);
            f.set("user", get(&c, "u"));
            f.ip("src_ip", get(&c, "src"));
            f.set("vpn_group", get(&c, "g"));
        }
        // Deny tcp src outside:203.0.113.9/40022 dst inside:10.0.0.5/22 by access-group "x"
        "106023" => {
            let Some(c) = re!(
                r"^Deny (?P<proto>(?:protocol )?\S+) src [^:\s]+:(?P<src>[0-9A-Fa-f:.]+)(?:/\d+)?(?:\([^)]*\))? dst [^:\s]+:(?P<dst>[0-9A-Fa-f:.]+)(?:/(?P<port>\d+))?"
            )
            .captures(text) else {
                return;
            };
            f.class("traffic", "deny", Some("denied"));
            f.ip("src_ip", get(&c, "src"));
            f.ip("dst_ip", get(&c, "dst"));
            f.port(get(&c, "port"));
            f.set("protocol", get(&c, "proto"));
        }
        // Built outbound TCP connection 1 for outside:8.8.8.8/443 (8.8.8.8/443) to inside:10.0.0.5/51000 (…)
        // The address after `for` is the OUTSIDE end whichever way the connection
        // went: for `inbound` it opened it, for `outbound` it is what was reached.
        "302013" | "302015" => {
            let Some(c) = re!(
                r"^Built (?P<dir>inbound|outbound) (?:Probe )?(?P<proto>TCP|UDP) connection \d+ for [^:\s]+:(?P<a>[0-9A-Fa-f:.]+)/(?P<ap>\d+) .*?\bto [^:\s]+:(?P<b>[0-9A-Fa-f:.]+)/(?P<bp>\d+)"
            )
            .captures(text) else {
                return;
            };
            f.class("traffic", "built", Some("success"));
            let (src, dst, port) = match &c["dir"] {
                "inbound" => ("a", "b", "bp"),
                _ => ("b", "a", "ap"),
            };
            f.ip("src_ip", get(&c, src));
            f.ip("dst_ip", get(&c, dst));
            f.port(get(&c, port));
            f.set("protocol", get(&c, "proto").map(|p| p.to_lowercase()));
        }
        _ => {}
    }
}
