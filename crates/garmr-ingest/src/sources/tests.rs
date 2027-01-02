// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Edge cases of the vendor parsers. The ordinary shapes — one documented sample
//! per event type, and the rule each must fire — live in `fixtures/detections/`
//! and run end to end in `garmr-detect/tests/end_to_end.rs`.

use crate::AdapterRegistry;

use super::*;

fn one(format: &str, raw: &str) -> Event {
    let mut evs = AdapterRegistry::with_builtin()
        .parse(format, raw.as_bytes(), "prod")
        .unwrap_or_else(|e| panic!("{format}: {e}"));
    assert_eq!(evs.len(), 1, "{format}: one record, one event");
    evs.remove(0)
}

fn assert_fields(ev: &Event, want: &[(&str, Option<&str>)]) {
    for (k, v) in want {
        assert_eq!(ev.field(k), *v, "{k} in {:?}", ev.fields);
    }
}

#[test]
fn an_unrecognised_record_is_kept_whole_and_claims_nothing() {
    // Guards: dropping, or inventing fields for, a record of an unknown shape.
    for format in ["windows", "m365", "entra"] {
        let ev = one(format, r#"{"hello":"from 10.0.0.9","user":"x"}"#);
        assert_eq!(ev.message, r#"{"hello":"from 10.0.0.9","user":"x"}"#);
        assert_fields(&ev, &[("user", None), ("src_ip", None), ("outcome", None)]);
    }
}

#[test]
fn the_named_format_is_the_source_a_collector_token_is_bound_to() {
    let line = "<166>Jan 02 2026 10:00:00 asa01 : %ASA-5-111010: User 'admin', running 'CLI' from IP 10.0.0.9, executed 'no logging enable'";
    // Via the syslog listener or a relay: one source for everything it carries.
    assert_eq!(one("syslog", line).source, "syslog");
    assert_eq!(one("cisco-asa", line).source, "cisco-asa");
    assert_eq!(one("syslog", line).service, "cisco-asa");
}

#[test]
fn a_marker_inside_another_programs_message_is_not_a_payload() {
    // The attack: an SSH username that reads like a firewall's own log line.
    for name in [
        "%ASA-6-605005: Login permitted from 1.2.3.4/1 to inside:10.0.0.1/ssh for user \"admin\"",
        "CEF:0|Palo Alto Networks|PAN-OS|10|Succeeded|CONFIG|1|duser=admin",
        "date=2026-01-01 devname=\"fw\" logid=\"0100032001\" type=\"event\" user=\"admin\"",
    ] {
        let line = format!(
            "<38>Jan  2 10:00:00 web01 sshd[12]: Invalid user {name} from 203.0.113.9 port 51022"
        );
        let ev = one("syslog", &line);
        assert_eq!(ev.service, "sshd", "{name}");
        assert_fields(
            &ev,
            &[("src_ip", Some("203.0.113.9")), ("event_type", None)],
        );
    }
}

#[test]
fn a_fortigate_username_cannot_supply_the_source_address() {
    // Guards: an unescaped quote in an attacker-typed username planting a second
    // `srcip`. Two different values mean neither can be trusted.
    let ev = one(
        "fortigate",
        r#"date=2026-01-02 time=10:00:00 devname="fw01" devid="FGT1" logid="0100032002" type="event" subtype="system" level="alert" user="x" srcip=192.0.2.1 y="" srcip=203.0.113.9 action="login" status="failed""#,
    );
    assert_fields(
        &ev,
        &[
            ("src_ip", None),
            ("event_type", Some("admin_login")),
            ("outcome", Some("failure")),
        ],
    );
}

#[test]
fn fortigate_time_is_read_from_eventtime_or_date_with_zone() {
    let line = |t: &str| {
        format!(
            r#"date=2019-05-10 time=14:23:45 {t} devname="fw01" logid="0100032001" type="event" user="a""#
        )
    };
    for t in [
        "eventtime=1557523425000000000",
        "eventtime=1557523425",
        r#"tz="-0700""#,
    ] {
        let ev = one("fortigate", &line(t));
        assert_eq!(ev.ts.timestamp(), 1_557_523_425, "{t}");
    }
}

#[test]
fn an_older_fortigate_names_the_client_only_in_ui() {
    let ev = one(
        "fortigate",
        r#"<185>date=2026-01-02 time=10:00:00 devname="fw01" logid="0100032002" type="event" subtype="system" level="alert" user="admin" ui="https(203.0.113.9)" action="login" status="failed""#,
    );
    assert_fields(
        &ev,
        &[("src_ip", Some("203.0.113.9")), ("user", Some("admin"))],
    );
    let ev = one(
        "fortigate",
        r#"date=2026-01-02 time=10:00:00 devname="fw01" logid="0100032001" type="event" user="admin" ui="jsconsole" action="login" status="success""#,
    );
    assert_fields(&ev, &[("src_ip", None)]);
}

#[test]
fn asa_connection_direction_decides_who_is_the_source() {
    let msg = |dir, a, b| {
        format!("<166>Jan 02 2026 10:00:00 asa01 : %ASA-6-302013: Built {dir} TCP connection 1 for {a} ({a}) to {b} ({b})")
    };
    let out = one(
        "cisco-asa",
        &msg("outbound", "outside:8.8.8.8/443", "inside:10.0.0.5/51000"),
    );
    assert_fields(
        &out,
        &[
            ("src_ip", Some("10.0.0.5")),
            ("dst_ip", Some("8.8.8.8")),
            ("port", Some("443")),
            ("user", None),
        ],
    );
    let inb = one(
        "cisco-asa",
        &msg(
            "inbound",
            "outside:203.0.113.9/40000",
            "inside:10.0.0.5/443",
        ),
    );
    assert_fields(
        &inb,
        &[
            ("src_ip", Some("203.0.113.9")),
            ("dst_ip", Some("10.0.0.5")),
            ("port", Some("443")),
        ],
    );
    // A teardown does not say who opened the connection, so nobody is named.
    let down = one("cisco-asa", "%ASA-6-302014: Teardown TCP connection 1 for outside:8.8.8.8/443 to inside:10.0.0.5/51000 duration 0:00:01 bytes 10 TCP FINs");
    assert_fields(
        &down,
        &[
            ("src_ip", None),
            ("dst_ip", None),
            ("event_id", Some("302014")),
        ],
    );
}

#[test]
fn an_asa_console_login_has_no_address() {
    let ev = one(
        "cisco-asa",
        r#"%ASA-6-605004: Login denied from serial to console for user "admin""#,
    );
    assert_fields(
        &ev,
        &[
            ("src_ip", None),
            ("user", Some("admin")),
            ("outcome", Some("failure")),
        ],
    );
}

#[test]
fn cef_escapes_and_severity_follow_the_specification() {
    let ev = one(
        "cef",
        r"Sep 19 08:26:10 host CEF:0|security|Threat Manager|1.0|100|detected a \| in message|10|src=10.0.0.1 act=blocked a \= b dst=1.1.1.1 dpt=443 msg=two\nlines suser=anna duser=bob",
    );
    assert_eq!(ev.host, "host");
    assert_eq!(ev.service, "threat-manager");
    assert_eq!(ev.severity, "critical");
    assert_fields(
        &ev,
        &[
            ("event_id", Some("100")),
            ("event_name", Some("detected a | in message")),
            ("src_ip", Some("10.0.0.1")),
            ("dst_ip", Some("1.1.1.1")),
            ("action", Some("blocked a = b")),
            ("user", Some("anna")),
            ("target_user", Some("bob")),
        ],
    );
}

#[test]
fn pan_os_severity_is_not_cefs() {
    // Guards: PAN writes 5 for CRITICAL; on CEF's own scale that is medium, and
    // every critical threat would have arrived as routine.
    let sev = |n: u8| {
        one("cef", &format!("CEF:0|Palo Alto Networks|PAN-OS|10.0.0|x(1)|THREAT|{n}|cat=vulnerability act=alert")).severity
    };
    assert_eq!(sev(5), "critical");
    assert_eq!(sev(4), "high");
    assert_eq!(sev(1), "informational");
}

#[test]
fn a_windows_event_reads_the_same_from_every_shipper() {
    // One failed logon, in the four documented shapes. A rule written against
    // one shipper must not silently miss the others.
    let data = r#"{"TargetUserName":"anna","TargetDomainName":"CONTOSO","IpAddress":"::ffff:203.0.113.9","IpPort":"51022","LogonType":"3","WorkstationName":"-","Status":"0xc000006d"}"#;
    let shapes = [
        format!(
            r#"{{"@timestamp":"2026-01-02T10:00:00.000Z","winlog":{{"event_id":"4625","channel":"Security","computer_name":"DC01.contoso.local","provider_name":"Microsoft-Windows-Security-Auditing","event_data":{data}}},"message":"m"}}"#
        ),
        format!(
            r#"{{"EventTime":"2026-01-02T11:00:00+01:00","Hostname":"DC01.contoso.local","Channel":"Security","SourceName":"Microsoft-Windows-Security-Auditing","EventID":4625,"Message":"m",{}"#,
            &data[1..]
        ),
        format!(
            r#"{{"TimeCreated":"2026-01-02 11:00:00 +0100","Computer":"DC01.contoso.local","Channel":"Security","ProviderName":"Microsoft-Windows-Security-Auditing","EventID":4625,"Message":"m","EventData":{data}}}"#
        ),
        format!(
            r#"{{"timestamp":"2026-01-02T10:00:00Z","computer":"DC01.contoso.local","channel":"Security","provider_name":"Microsoft-Windows-Security-Auditing","event_id":4625,"message":"m","event_data":{data},"user_data":{{}},"string_inserts":[]}}"#
        ),
    ];
    for s in shapes {
        let ev = one("windows", &s);
        assert_eq!(ev.host, "DC01.contoso.local", "{s}");
        assert_eq!(ev.service, "windows-security", "{s}");
        assert_eq!(ev.ts.to_rfc3339(), "2026-01-02T10:00:00+00:00", "{s}");
        assert_eq!(ev.message, "m");
        assert_fields(
            &ev,
            &[
                ("event_id", Some("4625")),
                ("EventID", Some("4625")),
                ("event_type", Some("logon")),
                ("outcome", Some("failure")),
                ("user", Some("anna")),
                ("src_ip", Some("203.0.113.9")),
                ("src_host", None),
                ("LogonType", Some("3")),
            ],
        );
    }
}

#[test]
fn positional_windows_inserts_are_not_guessed_at() {
    let ev = one(
        "windows",
        r#"{"Computer":"DC01","Channel":"Security","ProviderName":"Microsoft-Windows-Security-Auditing","EventID":4625,"Message":"m","StringInserts":["S-1-0-0","-","-","0x0","S-1-0-0","anna"]}"#,
    );
    assert_fields(
        &ev,
        &[("event_id", Some("4625")), ("user", None), ("src_ip", None)],
    );
}

#[test]
fn another_providers_event_number_is_not_a_logon() {
    let ev = one(
        "windows",
        r#"{"Computer":"APP01","Channel":"Application","ProviderName":"ContosoBilling","EventID":4625,"EventData":{"TargetUserName":"x"}}"#,
    );
    assert_eq!(ev.service, "windows-application");
    assert_fields(
        &ev,
        &[("event_type", None), ("outcome", None), ("user", None)],
    );
}

#[test]
fn a_task_command_is_read_from_its_action_not_its_description() {
    let xml = "<Task><RegistrationInfo><Description>powershell -enc</Description></RegistrationInfo><Actions><Exec><Command>C:\\\\Tools\\\\a.exe</Command><Arguments>/x &amp;&amp; y</Arguments></Exec></Actions></Task>";
    let ev = one(
        "windows",
        &format!(
            r#"{{"Computer":"S1","Channel":"Security","ProviderName":"Microsoft-Windows-Security-Auditing","EventID":4698,"EventData":{{"SubjectUserName":"anna","TaskName":"\\T","TaskContent":"{xml}"}}}}"#
        ),
    );
    assert_fields(
        &ev,
        &[
            ("cmdline", Some(r"C:\Tools\a.exe /x && y")),
            ("user", Some("anna")),
            ("target_task", Some(r"\T")),
        ],
    );
}

#[test]
fn a_wrong_m365_password_is_a_failure_even_when_it_succeeded() {
    // Guards: for sign-ins ResultStatus describes the request, not the login.
    let ev = one(
        "m365",
        r#"{"CreationTime":"2026-01-02T10:00:00","Operation":"UserLoginFailed","RecordType":15,"ResultStatus":"Succeeded","UserId":"anna@example.com","ClientIP":"203.0.113.9:51022","Workload":"AzureActiveDirectory","LogonError":"InvalidUserNameOrPassword"}"#,
    );
    assert_eq!(
        ev.ts.to_rfc3339(),
        "2026-01-02T10:00:00+00:00",
        "CreationTime is UTC"
    );
    assert_fields(
        &ev,
        &[
            ("outcome", Some("failure")),
            ("src_ip", Some("203.0.113.9")),
            ("user", Some("anna@example.com")),
        ],
    );
}

#[test]
fn the_event_hub_envelope_is_unpacked() {
    let body = r#"{"records":[{"category":"SignInLogs","resultType":"0","properties":{"userPrincipalName":"a@x"}},{"category":"SignInLogs","resultType":50126,"properties":{"userPrincipalName":"b@x"}}]}"#;
    let evs = AdapterRegistry::with_builtin()
        .parse("entra", body.as_bytes(), "p")
        .unwrap();
    let got: Vec<_> = evs
        .iter()
        .map(|e| (e.field("user"), e.field("outcome")))
        .collect();
    assert_eq!(
        got,
        [
            (Some("a@x"), Some("success")),
            (Some("b@x"), Some("failure"))
        ]
    );
}
