// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Is garmr itself all right, and can it reach anybody? The problems its own
//! watch has found ([`crate::watch`]), and a test message to every channel.

use super::*;

/// GET /api/operations — current problems, worst first, the channels they are
/// announced on, and the scheduled backups.
pub(super) async fn operations(State(st): State<ApiState>) -> ApiResult {
    let notifier = crate::watch::notifier();
    let backup = &st.cfg.backup;
    let (latest, error) = crate::watch::latest_backup();
    Ok(Json(json!({
        "problems": crate::watch::current(),
        // Null where this process announces nothing: a read replica.
        "channels": notifier.map(|n| n.channels()),
        // Null where no schedule is set.
        "backup": (backup.interval_secs > 0).then(|| json!({
            "every_secs": backup.interval_secs,
            "keep": backup.keep,
            "dir": backup.dir,
            "latest": latest,
            "error": error,
            // The archives are where the older events are, and only there.
            "cold_left_out": !backup.include_cold && st.cfg.retention.enabled,
        })),
    })))
}

/// POST /admin/notifications/test — send a test message to every channel and say
/// what each one answered.
pub(super) async fn test_notifications(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> ApiResult {
    let who = check_admin(&st, &headers)?;
    let notifier = crate::watch::notifier()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| bad("no notification channel is configured"))?;
    st.record_admin(
        &who,
        garmr_audit::action::NOTIFICATION_TEST,
        "notification",
        None,
        None,
    )?;
    let answers = notifier.deliver_notice(&test_notice(&who.user)).await;
    let channels: Vec<Value> = answers
        .iter()
        .map(|(channel, answer)| {
            json!({
                "channel": channel,
                "delivered": answer.is_ok(),
                "error": answer.as_ref().err().map(ToString::to_string),
            })
        })
        .collect();
    Ok(Json(json!({ "channels": channels })))
}

/// Marked as urgent, so that it also reaches the channels that only take that.
pub(crate) fn test_notice(who: &str) -> garmr_agent::Notice {
    garmr_agent::Notice {
        subject: "garmr: test message".into(),
        body: format!(
            "This is a test, sent by {who}. Nothing has happened.\n\
             If you can read it, garmr can reach you here."
        ),
        page: true,
    }
}
