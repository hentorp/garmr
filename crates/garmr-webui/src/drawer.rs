// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The universal entity drawer — a fast pivot surface. From any table, timeline,
//! graph or case, `store.peek(kind, name)` slides in a compact panel with the
//! entity's identity, recent cases and activity, plus a link to its full page.
//! It never re-implements a full page; it is a peek.

use leptos::prelude::*;
use serde_json::Value;

use crate::route::View;
use crate::views::Fetch;
use crate::{api, ui, when, Store};

#[component]
pub fn EntityDrawer() -> impl IntoView {
    let store = expect_context::<Store>();
    let f = Fetch::new();

    // Focus moves into the drawer when it opens and returns to the control that
    // opened it when it closes, so pivoting into an entity and back does not
    // strand a keyboard user at the top of the document.
    let opener = StoredValue::new_local(None::<web_sys::HtmlElement>);
    Effect::new(move |_| {
        crate::ui::manage_modal_focus(store.drawer.get().is_some(), "entity-drawer", opener);
    });

    // Refetch whenever the drawer target changes.
    Effect::new(move |_| {
        if let Some((kind, name)) = store.drawer.get() {
            f.load(format!(
                "/api/entity/{}/{}",
                api::enc(&kind),
                api::enc(&name)
            ));
        }
    });

    view! {
        {move || store.drawer.get().map(|(kind, name)| {
            let (k_open, n_open) = (kind.clone(), name.clone());
            let open_full = move || {
                store.drawer.set(None);
                match k_open.as_str() {
                    "user" | "staff" | "person" => store.nav.go(View::User(n_open.clone())),
                    "host" => store.nav.go(View::Application(n_open.clone())),
                    _ => store.nav.go(View::Entity(k_open.clone(), n_open.clone())),
                }
            };
            view! {
                <div class="drawer-scrim" on:click=move |_| store.drawer.set(None)></div>
                <aside class="drawer" id="entity-drawer" tabindex="-1"
                    role="dialog" aria-modal="true" aria-label="Entity details"
                    on:keydown=move |ev: web_sys::KeyboardEvent| crate::ui::trap_tab(&ev, "entity-drawer")>
                    <div class="drawer-head">
                        <div>
                            {ui::pill("dim", crate::views::graph::kind_word(&kind))}
                            <span class="drawer-name mono">{name.clone()}</span>
                        </div>
                        <button class="iconbtn" aria-label="Close" on:click=move |_| store.drawer.set(None)>{crate::icons::icon(crate::icons::CLOSE)}</button>
                    </div>
                    <div class="drawer-body">
                        {move || {
                            if let Some(e) = f.err.get() { return super::views::error_state(e); }
                            match f.data.get() {
                                None => ui::loading("loading…"),
                                Some(p) => drawer_body(&p),
                            }
                        }}
                    </div>
                    <div class="drawer-foot">
                        <button class="btn primary" on:click=move |_| open_full()>"Open full page"</button>
                    </div>
                </aside>
            }
        })}
    }
}

fn drawer_body(p: &Value) -> AnyView {
    let cases = super::views::arr(p, "cases");
    let recent = super::views::arr(p, "recent_events");
    let open = cases
        .iter()
        .filter(|c| api::s(c, "state") != "closed")
        .count() as i64;
    view! {
        <div class="drawer-stats">
            {ui::pill(if open > 0 { "warn" } else { "pass" }, match open {
                0 => "Nothing open".to_string(),
                n => ui::count(n, "open investigation", "open investigations"),
            })}
        </div>
        <h3>"Investigations"</h3>
        {if cases.is_empty() { ui::empty("None.") } else {
            view! {
                <div class="drawer-list">
                    {cases.into_iter().take(6).map(|c| view! {
                        <div class="drawer-row">
                            {ui::state_badge(&api::s(&c, "state"))}
                            <span class="grow">{crate::event::case_name(&c)}</span>
                            <span class="mono dimtext">{api::short(&c, "id")}</span>
                        </div>
                    }).collect_view()}
                </div>
            }.into_any()
        }}
        <h3>"Recent events"</h3>
        {if recent.is_empty() { ui::empty("None.") } else {
            view! {
                <div class="drawer-list">
                    {recent.into_iter().take(8).map(|e| view! {
                        <div class="drawer-evt">
                            <span class="dimtext">{when::when_exact(&api::s(&e, "event_ts"))}</span>
                            <span class="mono">{api::clean(&api::s(&e, "message"))}</span>
                        </div>
                    }).collect_view()}
                </div>
            }.into_any()
        }}
    }
    .into_any()
}
