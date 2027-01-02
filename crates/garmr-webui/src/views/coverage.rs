// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Which kinds of security events arrive, from which systems. Being connected is not
//! the same as telling what one has to know, and the difference is not seen in a count
//! of events.

use leptos::prelude::*;
use serde_json::Value;

use crate::{api, ui, when, Store};

/// The kinds, as column heads have room for. The API has the full names.
fn short(kind: &str) -> &'static str {
    match kind {
        "denied_access" => "failed attempts",
        "access" => "access",
        "administration" => "admin use",
        "configuration" => "configuration",
        "permissions" => "permissions",
        "data_access" => "data access",
        _ => "other",
    }
}

/// The day of a moment: what matters here is whether it still happens.
fn day(iso: &str) -> String {
    let said = when::text(iso);
    said.rsplit_once(' ')
        .map_or_else(|| said.clone(), |(day, _)| day.to_string())
}

/// What no system has sent, as a sentence.
fn missing(kinds: &[Value]) -> Option<String> {
    let none: Vec<String> = kinds
        .iter()
        .filter(|k| api::num(k, "systems") == 0)
        .map(|k| api::s(k, "label").to_lowercase())
        .collect();
    let list = match none.as_slice() {
        [] => return None,
        [one] => one.clone(),
        [first @ .., last] => format!("{} or {last}", first.join(", ")),
    };
    Some(format!("No system has sent anything about {list}."))
}

pub fn section(store: Store) -> AnyView {
    let days = RwSignal::new("30".to_string());
    let f = super::Fetch::new();
    Effect::new(move |_| f.load(format!("/api/log-coverage?days={}", days.get())));
    let body = move || {
        if let Some(e) = f.err.get() {
            return super::error_state(e);
        }
        let Some(v) = f.data.get() else {
            return ui::loading("counting…");
        };
        if v.get("counting").and_then(Value::as_bool) == Some(false) {
            return ui::empty(
                "This server is a read-only copy and receives no events itself. Look on the one it follows.",
            );
        }
        let systems = super::arr(&v, "systems");
        if systems.is_empty() {
            return ui::empty("No events in this period. What arrives from now on is counted.");
        }
        let kinds = super::arr(&v, "kinds");
        let ids: Vec<String> = kinds.iter().map(|k| api::s(k, "id")).collect();
        let mut heads = vec!["system", "hosts", "latest"];
        heads.extend(ids.iter().map(|id| short(id)));
        view! {
            <div>
                {missing(&kinds).map(|m| ui::banner("warn", m))}
                {(v.get("some_left_out").and_then(Value::as_bool) == Some(true)).then(|| ui::banner(
                    "warn", "More names of hosts and programs have arrived than garmr keeps count of. Some systems are missing here."))}
                {super::table(&heads, systems.into_iter().map(|s| {
                    let silent = super::arr(&s, "silent_hosts");
                    view! {
                        <tr>
                            <td>
                                <span class="mono">{api::s(&s, "service")}</span>
                                <div class="dimtext">{api::s(&s, "source")}</div>
                            </td>
                            <td>
                                {api::num(&s, "hosts").to_string()}
                                {(!silent.is_empty()).then(|| {
                                    let names = silent.iter().take(5).map(|h| api::s(h, "host")).collect::<Vec<_>>().join(", ");
                                    let more = silent.len().saturating_sub(5);
                                    let names = if more > 0 { format!("{names} and {more} more") } else { names };
                                    view! { <div class="dimtext">{format!("Silent for over a day: {names}")}</div> }
                                })}
                            </td>
                            <td class="time dimtext">{when::when(&api::s(&s, "last"))}</td>
                            {ids.iter().map(|id| {
                                let last = s.get("kinds").map(|k| api::s(k, id)).unwrap_or_default();
                                view! {
                                    <td class="time">{if last.is_empty() {
                                        view! { <span class="dimtext">"none"</span> }.into_any()
                                    } else {
                                        ui::pill("pass", day(&last))
                                    }}</td>
                                }
                            }).collect_view()}
                        </tr>
                    }
                }).collect_view().into_any())}
                <p class="sub">{format!("Counted since {}.", day(&api::s(&v, "counted_since")))}</p>
            </div>
        }
        .into_any()
    };
    view! {
        <section class="sect">
            <h2>"What is logged"{ui::help_tip("The kinds of events that MCFFS 2026:11 (chapter 4, section 21) asks essential and important entities to log, and when each system last sent one. \"None\" means garmr has not recognised one: the system had nothing to tell, or is not set up to tell it.")}</h2>
            <div class="row">
                <label>"Period "
                    <select
                        prop:value=move || days.get()
                        on:change=move |ev| days.set(event_target_value(&ev))
                    >
                        <option value="7">"7 days"</option>
                        <option value="30" selected>"30 days"</option>
                        <option value="90">"90 days"</option>
                        <option value="365">"A year"</option>
                    </select>
                </label>
                {move || {
                    let days = days.get();
                    super::report::document_button(
                        store,
                        "Write a report over the period",
                        format!("/api/log-coverage/document?days={days}"),
                        format!("garmr-monitoring-{days}-days.html"),
                    )
                }}
            </div>
            {body}
        </section>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_is_missing_is_said_in_one_sentence() {
        let kind = |label: &str, systems: i64| json!({ "label": label, "systems": systems });
        let all = [
            kind("Access to systems", 2),
            kind("Changed configuration", 1),
        ];
        assert_eq!(missing(&all), None);
        let some = [
            kind("Denied access and failed attempts", 0),
            kind("Access to systems", 2),
            kind("Changed configuration", 0),
        ];
        assert_eq!(
            missing(&some).unwrap(),
            "No system has sent anything about denied access and failed attempts or changed configuration."
        );
    }
}
