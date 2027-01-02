// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Microsoft 365 unified audit log records, as the Office 365 Management Activity
//! API returns them.
//!
//! Schema: <https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema>;
//! Exchange admin parameters:
//! <https://learn.microsoft.com/en-us/purview/audit-log-exchange-properties>.
//!
//! Two traps in it. `CreationTime` is UTC but does not say so. And for a sign-in
//! (`AzureActiveDirectoryStsLogon`) `ResultStatus` says whether the REQUEST was
//! processed: a wrong password is `Succeeded` with a `LogonError`, so reading
//! `ResultStatus` alone reports every password-spray attempt as a login.

use chrono::{DateTime, NaiveDateTime, Utc};
use garmr_core::Event;
use serde_json::Value;

use super::{at, scalar, Fields, Parsed};
use crate::normalize;

pub(super) fn to_event(v: &Value, env: &str) -> Event {
    let mut f = Fields::default();
    let workload = at(v, &["Workload"]);
    if let Some(op) = at(v, &["Operation"]) {
        // Entra operations carry a trailing "." here and none in Entra's own log.
        let op = op.trim_end_matches('.');
        f.set("event_id", Some(op));
        f.set("action", Some(op));
        f.set("event_type", class(op));
        f.set("outcome", outcome(v, op));
    }
    let user = at(v, &["UserId"]);
    f.set("user", user.as_deref());
    for k in ["ClientIP", "ClientIPAddress", "ActorIpAddress"] {
        f.ip("src_ip", at(v, &[k]));
    }
    f.set("workload", workload.as_deref());
    f.set("record_type", at(v, &["RecordType"]));
    f.set("object", at(v, &["ObjectId"]));
    f.set("logon_error", at(v, &["LogonError"]));
    f.set(
        "target_user",
        at(v, &["ObjectId"])
            .filter(|o| workload.as_deref() == Some("AzureActiveDirectory") && o.contains('@')),
    );
    for (list, prefix, name, value) in [
        ("Parameters", "Parameters", "Name", "Value"),
        (
            "OperationProperties",
            "OperationProperties",
            "Name",
            "Value",
        ),
        ("ModifiedProperties", "modified", "Name", "NewValue"),
    ] {
        named_values(v.get(list), prefix, name, value, &mut f);
    }
    forwarding(user.as_deref(), &mut f);
    // A mailbox administrator granting access to a colleague's assistant is a
    // ticket; granting it to themselves is how a mailbox gets read.
    if f.0.get("event_type").map(String::as_str) == Some("mailbox_permission_added") {
        let grantee = f.0.get("Parameters.User").cloned();
        if let (Some(g), Some(u)) = (grantee, &user) {
            f.set("self_grant", g.eq_ignore_ascii_case(u).then_some("true"));
        }
    }

    Parsed {
        ts: at(v, &["CreationTime"]).and_then(|t| utc(&t)),
        // The workload is the closest thing to a host: the service surface the
        // action happened on.
        host: workload.or_else(|| Some("m365".into())),
        service: "Microsoft 365".into(),
        log_type: "app",
        fields: f,
        ..Default::default()
    }
    .into_event("m365", env, &v.to_string())
}

/// Where an inbox rule or mailbox setting sends mail, and whether that is outside
/// the organisation.
///
/// "Outside" is only claimed when a recipient is a full address in another domain
/// than the account making the change. Exchange may log a display name instead,
/// and that says nothing either way.
fn forwarding(user: Option<&str>, f: &mut Fields) {
    let to: Vec<String> = [
        "ForwardTo",
        "ForwardAsAttachmentTo",
        "RedirectTo",
        "ForwardingSmtpAddress",
        "ForwardingAddress",
    ]
    .iter()
    .filter_map(|k| f.0.get(&format!("Parameters.{k}")).cloned())
    .collect();
    if to.is_empty() {
        return;
    }
    let to = to.join(";");
    let own = user.and_then(|u| Some(u.rsplit_once('@')?.1.to_ascii_lowercase()));
    let external = own.is_some_and(|own| {
        to.split([';', ','])
            .filter_map(|r| Some(r.trim().rsplit_once('@')?.1))
            .any(|domain| !domain.eq_ignore_ascii_case(&own))
    });
    f.0.insert("event_type".into(), "mail_forwarding".into());
    f.set("forward_to", Some(&to));
    f.set("forward_external", external.then_some("true"));
}

/// `CreationTime` is documented as UTC and written without a zone.
fn utc(s: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
        .map(|n| n.and_utc())
        .ok()
        .or_else(|| normalize::timestamp(s, Utc::now()))
}

fn outcome(v: &Value, op: &str) -> Option<&'static str> {
    if at(v, &["LogonError"]).is_some() || op == "UserLoginFailed" {
        return Some("failure");
    }
    // Exchange admin records say True/False, the rest Succeeded/Failed/Success.
    // PartiallySucceeded is neither.
    match at(v, &["ResultStatus"])?.to_ascii_lowercase().as_str() {
        "succeeded" | "success" | "true" => Some("success"),
        "failed" | "failure" | "false" => Some("failure"),
        _ => None,
    }
}

/// Copy an array of `{Name, Value}` objects into `prefix.<Name>` fields.
pub(super) fn named_values(
    list: Option<&Value>,
    prefix: &str,
    name: &str,
    value: &str,
    f: &mut Fields,
) {
    let items = list.and_then(Value::as_array).into_iter().flatten();
    for item in items.take(super::MAX_VERBATIM_FIELDS) {
        let Some(key) = item.get(name).and_then(Value::as_str) else {
            continue;
        };
        let text = match item.get(value) {
            Some(v @ (Value::Array(_) | Value::Object(_))) => Some(v.to_string()),
            Some(v) => scalar(v),
            None => None,
        };
        // Directory properties are JSON inside a string: `"\"Global Administrator\""`.
        let text = text.map(|t| match serde_json::from_str::<Value>(&t) {
            Ok(Value::String(inner)) => inner,
            _ => t,
        });
        f.set(&format!("{prefix}.{}", normalize::clamp(key, 64)), text);
    }
}

/// garmr's class for an operation. The directory names are from
/// <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities>
/// and are the same in Entra's own audit log, so [`super::entra`] uses this too.
pub(super) fn class(op: &str) -> Option<&'static str> {
    // PIM logs the assignment under its own name, with who made it; the plain
    // "Add member to role" that follows names the MS-PIM service instead.
    if op.starts_with("Add member to role in PIM completed")
        || op.starts_with("Add eligible member to role in PIM completed")
    {
        return Some("role_member_added");
    }
    Some(match op {
        "UserLoggedIn" | "UserLoginFailed" => "sign_in",
        "New-InboxRule" | "Set-InboxRule" | "UpdateInboxRules" => "mailbox_rule",
        "Add-MailboxPermission" => "mailbox_permission_added",
        "Add member to role" | "Add eligible member to role" | "Add scoped member to role" => {
            "role_member_added"
        }
        "Consent to application" | "Add delegated permission grant" => "app_consent",
        "Disable Strong Authentication" | "Admin deleted security info" => "mfa_removed",
        "Add Conditional Access policy"
        | "Update Conditional Access policy"
        | "Delete Conditional Access policy" => "conditional_access_changed",
        _ => return None,
    })
}
