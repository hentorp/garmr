// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Data Sources — what sends events and whether it still does, what kinds of
//! security events arrive, whether anything was lost on the way, and the archive.
//! Everything else depends on this.

use leptos::prelude::*;

use crate::route::Area;
use crate::{api, ui, Store};

pub fn view(store: Store) -> impl IntoView {
    let ingest = super::Fetch::new();
    ingest.load("/api/ingest/health".into());
    let collectors = super::Fetch::new();
    collectors.load("/api/collectors".into());
    let reload = move || {
        ingest.load("/api/ingest/health".into());
        collectors.load("/api/collectors".into());
    };

    view! {
        <div class="page">
            <div class="page-header row">
                <div class="grow"><h1>"Data Sources"</h1><div class="sub">{Area::DataSources.blurb()}</div></div>
                <button class="btn ghost" on:click=move |_| reload()>{ui::refresh_label("Refresh")}</button>
            </div>

            <section class="sect">
                <h2>"Sources"{ui::help_tip("Every system that sends events to garmr. A source that has sent nothing for an hour counts as silent. That usually means that something is broken there, and it can mean that somebody has turned the logging off.")}</h2>
                {ingest.framed("sources", "No source has sent anything yet. Point a syslog forwarder or the garmr agent at this server, and its events will show up here.", |rows| {
                    super::table(&["source", "state", "last heard from", "events", "delay"],
                        rows.into_iter().map(|s| {
                            let quiet = api::num(&s, "staleness_secs");
                            let (word, cls) = if quiet > 3600 { ("silent", "bad") } else if quiet > 600 { ("slow", "warn") } else { ("sending", "pass") };
                            view! {
                                <tr>
                                    <td class="mono">{api::s(&s, "source")}</td>
                                    <td>{ui::pill(cls, word)}</td>
                                    <td>{format!("{} ago", span(quiet))}</td>
                                    <td class="num">{api::num(&s, "events").to_string()}</td>
                                    // From the moment it happened there until it was stored here.
                                    <td class="dimtext">{span(api::num(&s, "ingest_lag_secs"))}</td>
                                </tr>
                            }
                        }).collect_view().into_any())
                })}
            </section>

            {super::coverage::section(store)}

            <section class="sect">
                <h2>"Has everything arrived?"{ui::help_tip("The garmr agent numbers every batch it sends, so garmr can tell when one is missing. Lost: it never came. Not arrived yet: it may still be on its way. Received twice: harmless, garmr keeps one.")}</h2>
                {collectors.framed("collectors", "No garmr agent has sent anything yet. Only the agent numbers what it sends, so for other sources this cannot be checked.", |rows| {
                    super::table(&["agent", "state", "lost", "not arrived yet", "received twice"],
                        rows.into_iter().map(|c| {
                            let gaps = api::num(&c, "gaps");
                            let outstanding = api::num(&c, "outstanding");
                            let replays = api::num(&c, "replays");
                            let (word, cls) = if gaps > 0 { ("events lost", "bad") }
                                else if outstanding > 0 { ("waiting", "warn") }
                                else { ("complete", "pass") };
                            view! {
                                <tr>
                                    <td>
                                        <span class="mono">{api::s(&c, "collector_id")}</span>
                                        <div class="dimtext">{format!("Run {}, up to batch {}", api::num(&c, "epoch"), api::num(&c, "high_seq"))}</div>
                                    </td>
                                    <td>{ui::pill(cls, word)}</td>
                                    <td class="num">{gaps.to_string()}</td>
                                    <td class="num">{outstanding.to_string()}</td>
                                    <td class="num">{replays.to_string()}</td>
                                </tr>
                            }
                        }).collect_view().into_any())
                })}
            </section>

            <section class="sect">
                <h2>"Archive of older events"</h2>
                {move || store.caps.get().map(|c| {
                    let fs = c.feature("cold_storage");
                    if fs.state == "healthy" {
                        view! { <div class="row">{ui::pill("pass", "older events are archived")}</div> }.into_any()
                    } else {
                        ui::disabled_panel("Archive", &fs)
                    }
                })}
            </section>
        </div>
    }
}

/// A length of time in its largest whole unit: "40 seconds", "3 hours".
pub fn span(secs: i64) -> String {
    let secs = secs.max(0);
    match secs {
        0..=59 => ui::count(secs, "second", "seconds"),
        60..=3599 => ui::count(secs / 60, "minute", "minutes"),
        3600..=172_799 => ui::count(secs / 3600, "hour", "hours"),
        _ => ui::count(secs / 86_400, "day", "days"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_of_time_is_said_in_one_unit() {
        assert_eq!(span(-3), "0 seconds");
        assert_eq!(span(1), "1 second");
        assert_eq!(span(3599), "59 minutes");
        assert_eq!(span(4000), "1 hour");
        assert_eq!(span(90_000), "25 hours");
        assert_eq!(span(200_000), "2 days");
    }
}
