// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Learning — the safe learning plane, shown as the Learning tab of Detections:
//! the live champion detector-config, its challengers (versions awaiting
//! evaluation/approval), and the dangerous-miss register. The lifecycle stages
//! (suggested → evaluated → approved → active → rolled back) are shown by each
//! registry record's approval/active state; a challenger goes live only via an
//! audited `registry promote`.

use leptos::prelude::*;
use serde_json::Value;

use crate::{api, ui, when, Store};

pub fn tab(store: Store) -> AnyView {
    let _ = &store;
    let active = super::Fetch::new();
    let detectors = super::Fetch::new();
    let misses = super::Fetch::new();
    let shadow = super::Fetch::new();
    let shadow_scores = super::Fetch::new();
    active.load("/api/registry/active".into());
    detectors.load("/api/registry/detector_config".into());
    misses.load("/api/false-negatives".into());
    shadow.load("/api/shadow/summary".into());
    shadow_scores.load("/api/shadow/scores".into());

    view! {
        <div>
            <p class="sub">"How sensitive garmr's detectors are can be learned from your own events. A new version is tried beside the one in use, and changes nothing until an administrator puts it in use."</p>

            <section class="sect">
                <h2>"In use"</h2>
                {move || {
                    let champ: Vec<Value> = active.rows("active").into_iter().filter(|r| api::s(r, "kind") == "detector_config").collect();
                    if champ.is_empty() {
                        return ui::empty("The settings garmr came with.");
                    }
                    reg_table(champ)
                }}
            </section>

            <section class="sect">
                <h2>"All versions"</h2>
                {detectors.framed("records", "None yet. A version is made on the server, with garmr learn.", reg_table)}
            </section>

            <section class="sect">
                <h2>"On trial"</h2>
                <p class="sub">"A version on trial judges every event beside the one in use. Where the two differ is written down here. It alerts nobody."</p>
                {move || {
                    if let Some(e) = shadow.err.get() {
                        return super::error_state(e);
                    }
                    let Some(v) = shadow.data.get() else {
                        return ui::loading("loading…");
                    };
                    let enabled = v.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                    let has_challenger = v
                        .get("active_challenger")
                        .map(|c| !c.is_null())
                        .unwrap_or(false);
                    if !enabled || !has_challenger {
                        return ui::empty("No version is on trial. To try one, set GARMR_SHADOW on the server and promote the version to the shadow channel.");
                    }
                    let ch = v.get("active_challenger").cloned().unwrap_or_default();
                    let rec = api::s(&v, "recommendation");
                    let rc = if rec.starts_with("REJECT") {
                        "bad"
                    } else if rec.starts_with("REVIEW") {
                        "warn"
                    } else if rec.starts_with("PROMOTE") {
                        "pass"
                    } else {
                        "dim"
                    };
                    view! {
                        <p>{ui::pill(rc, rec)}</p>
                        {ui::kv_list(vec![
                            ("On trial", format!("{} {}", api::s(&ch, "name"), api::s(&ch, "version"))),
                            ("Events judged", api::num(&v, "events_scored").to_string()),
                            ("Where the two differ", api::num(&v, "diff_events").to_string()),
                            ("Found only by the one on trial", api::num(&v, "challenger_only").to_string()),
                            ("Found only by the one in use", api::num(&v, "champion_only").to_string()),
                            ("Attacks the one on trial missed", api::num(&v, "dangerous_misses").to_string()),
                        ])}
                    }
                    .into_any()
                }}
                {shadow_scores.framed("rows", "No differences written down.", |rows| {
                    super::table(&["time", "who", "to what", "only the one on trial", "only the one in use", ""],
                        rows.into_iter().map(|r| {
                            let joined = |k: &str| r.get(k).and_then(Value::as_array)
                                .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                                .unwrap_or_default();
                            let dangerous = r.get("dangerous_miss").and_then(Value::as_bool).unwrap_or(false);
                            view! {
                                <tr>
                                    <td class="time">{when::when(&api::s(&r, "at"))}</td>
                                    <td class="mono">{api::clean(&api::s(&r, "actor"))}</td>
                                    <td class="mono dimtext">{api::clean(&api::s(&r, "object"))}</td>
                                    <td class="mono">{joined("added")}</td>
                                    <td class="mono">{joined("removed")}</td>
                                    <td>{dangerous.then(|| ui::pill("bad", "missed an attack"))}</td>
                                </tr>
                            }
                        }).collect_view().into_any())
                })}
            </section>

            <section class="sect">
                <h2>"What garmr has missed"{ui::help_tip("Something bad that garmr did not report, and that somebody found another way. New versions are tested against these.")}</h2>
                {misses.framed("false_negatives", "Nothing has been reported as missed.", |rows| {
                    super::table(&["time", "verdict", "severity", "what happened"],
                        rows.into_iter().map(|r| view! {
                            <tr>
                                <td class="time">{when::when(&api::s(&r, "created_at"))}</td>
                                <td>{ui::pill("bad", crate::status::humanize(&api::s(&r, "disposition")))}</td>
                                <td class="num">{api::num(&r, "severity").to_string()}</td>
                                <td class="msg">{api::clean(&api::s(&r, "narrative"))}</td>
                            </tr>
                        }).collect_view().into_any())
                })}
            </section>
        </div>
    }
    .into_any()
}

/// Versions of something garmr runs on, and which of them is in use.
pub fn reg_table(rows: Vec<Value>) -> AnyView {
    super::table(&["what", "version", "state", "in use", "fingerprint"],
        rows.into_iter().map(|r| {
            let approval = api::s(&r, "approval");
            let approval = if approval.is_empty() { api::s(&r, "state") } else { approval };
            let active = r.get("active").and_then(Value::as_bool).unwrap_or(false);
            let ac = match approval.as_str() { "approved" | "active" => "pass", "rejected" | "retired" => "bad", "draft" | "suggested" => "warn", _ => "dim" };
            view! {
                <tr>
                    <td><span class="mono">{api::clean(&api::s(&r, "name"))}</span>
                        <div class="dimtext">{crate::status::humanize(&api::s(&r, "kind"))}</div></td>
                    <td class="mono dimtext">{api::clean(&api::s(&r, "version"))}</td>
                    <td>{ui::pill(ac, if approval.is_empty() { "—".into() } else { crate::status::humanize(&approval) })}</td>
                    <td>{active.then(|| ui::pill("pass", "yes"))}</td>
                    <td class="mono dimtext">{api::short(&r, "content_digest")}</td>
                </tr>
            }
        }).collect_view().into_any())
}
