// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Microsoft Entra ID sign-in and audit logs, as diagnostic settings stream them
//! to an Azure Event Hub: `{"records": [{"category": …, "properties": {…}}]}`.
//!
//! Envelope: <https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-activity-log-schemas>;
//! sign-in properties:
//! <https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs>.

use chrono::Utc;
use garmr_core::Event;
use serde_json::Value;

use super::{at, m365, Fields, Parsed};
use crate::normalize;

pub(super) fn to_event(v: &Value, env: &str) -> Event {
    let mut f = Fields::default();
    let category = at(v, &["category"]);
    f.set("category", category.as_deref());
    match category.as_deref() {
        Some("AuditLogs") => audit(v, &mut f),
        Some(c) if c.ends_with("SignInLogs") => sign_in(v, &mut f),
        _ => {}
    }
    f.ip("src_ip", at(v, &["callerIpAddress"]));
    f.set("tenant_id", at(v, &["tenantId"]));
    f.set("correlation_id", at(v, &["correlationId"]));

    let now = Utc::now();
    Parsed {
        ts: at(v, &["time"]).and_then(|t| normalize::timestamp(&t, now)),
        host: Some("entra-id".into()),
        service: "Entra ID".into(),
        log_type: "app",
        fields: f,
        ..Default::default()
    }
    .into_event("entra", env, &v.to_string())
}

fn sign_in(v: &Value, f: &mut Fields) {
    let p = |path: &[&str]| at(v.get("properties").unwrap_or(&Value::Null), path);
    // resultType is the sign-in error code; "0" is the only success. Interrupts
    // (MFA required, consent required) are codes too and count as not signed in.
    let code = at(v, &["resultType"]).or_else(|| p(&["status", "errorCode"]));
    f.class(
        "sign_in",
        "sign-in",
        code.as_deref()
            .map(|c| if c == "0" { "success" } else { "failure" }),
    );
    f.set("event_id", code);
    f.set(
        "user",
        p(&["userPrincipalName"]).or_else(|| p(&["servicePrincipalName"])),
    );
    f.ip("src_ip", p(&["ipAddress"]));
    f.set("client_app", p(&["clientAppUsed"]));
    f.set("app", p(&["appDisplayName"]));
    f.set("reason", at(v, &["resultDescription"]));
}

fn audit(v: &Value, f: &mut Fields) {
    let props = v.get("properties").unwrap_or(&Value::Null);
    let p = |path: &[&str]| at(props, path);
    if let Some(op) = p(&["activityDisplayName"]).or_else(|| at(v, &["operationName"])) {
        f.set("event_id", Some(&op));
        f.set("action", Some(&op));
        f.set("event_type", m365::class(&op));
    }
    f.set(
        "outcome",
        p(&["result"]).filter(|r| r == "success" || r == "failure"),
    );
    f.set(
        "user",
        p(&["initiatedBy", "user", "userPrincipalName"])
            .or_else(|| p(&["initiatedBy", "app", "displayName"])),
    );
    f.ip("src_ip", p(&["initiatedBy", "user", "ipAddress"]));
    f.set("logged_by", p(&["loggedByService"]));
    for t in props
        .get("targetResources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(16)
    {
        match at(t, &["type"]).as_deref() {
            Some("User") => f.set("target_user", at(t, &["userPrincipalName"])),
            Some("ServicePrincipal" | "Application") => {
                f.set("target_app", at(t, &["displayName"]))
            }
            Some("Role") => f.set("target_role", at(t, &["displayName"])),
            _ => {}
        }
        m365::named_values(
            t.get("modifiedProperties"),
            "modified",
            "displayName",
            "newValue",
            f,
        );
    }
}
