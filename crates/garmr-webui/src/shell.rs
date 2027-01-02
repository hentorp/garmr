// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The application shell: the rail (the areas, and at its foot whether garmr is
//! up and who is signed in), the top bar (breadcrumbs, search trigger, time
//! range, theme), the strips that speak on every page, and the activity toast.
//! All navigation goes through [`Nav`], so every destination is a real URL.

use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::route::{Area, View};
use crate::timerange;
use crate::{api, icons, theme, ui, when, Store, TimeRange};

/// The areas grouped by the analyst's phase of work. A line parts the groups on
/// screen; their names are for assistive tech, since the entries speak for
/// themselves.
const GROUPS: [(&str, &[Area]); 4] = [
    ("Monitor", &[Area::CommandCenter]),
    (
        "Investigate",
        &[
            Area::Investigations,
            Area::Audit,
            Area::Users,
            Area::Applications,
            Area::Resources,
        ],
    ),
    (
        "Detect & govern",
        &[Area::Detections, Area::Policies, Area::Intelligence],
    ),
    ("Operate", &[Area::DataSources, Area::System]),
];

#[component]
pub fn Rail() -> impl IntoView {
    let store = expect_context::<Store>();

    // Below the layout breakpoint the rail is an off-canvas drawer. Closing it
    // on navigation is what makes it usable on a phone: tapping a destination
    // should take you there, not leave the menu covering it.
    Effect::new(move |_| {
        store.nav.view.get();
        store.nav_open.set(false);
    });

    // Lock background scrolling while the drawer covers the page, so a swipe
    // scrolls the menu rather than the content behind it.
    Effect::new(move |before: Option<bool>| {
        let open = store.nav_open.get();
        if let Some(b) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.body())
        {
            let _ = if open {
                b.class_list().add_1("nav-locked")
            } else {
                b.class_list().remove_1("nav-locked")
            };
        }
        // Move focus into the drawer when it opens, and back to the toggle when it
        // closes, so a keyboard or screen-reader user is never stranded. Not when
        // the page has just loaded: nobody closed anything, and the menu button
        // would take the focus from the page.
        if before.is_none_or(|b| b == open) {
            return open;
        }
        let id = if open { "primary-nav" } else { "nav-toggle" };
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id(id))
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = el.focus();
        }
        open
    });

    view! {
        // The backdrop only exists while the drawer is open; clicking it closes.
        {move || store.nav_open.get().then(|| view! {
            <div class="nav-scrim" on:click=move |_| store.nav_open.set(false)
                aria-hidden="true"></div>
        })}
        <nav class="rail" id="primary-nav" tabindex="-1" aria-label="Primary"
            class:open=move || store.nav_open.get()>
            <div class="brand">
                {icons::mark()}
                <span class="brand-name">"garmr"</span>
                <span class="brand-sub">"console"</span>
                <button class="iconbtn sm nav-close" aria-label="Close navigation menu"
                    on:click=move |_| store.nav_open.set(false)>{icons::icon(icons::CLOSE)}</button>
            </div>
            <div class="rail-nav">
                {GROUPS.into_iter().map(|(group, areas)| view! {
                    <div class="nav-group" role="group" aria-label=group>
                        {areas.iter().copied().map(|a| nav_item(store, a)).collect_view()}
                    </div>
                }).collect_view()}
            </div>
            <div class="rail-foot">
                <Health/>
                // Identity of the auth posture, and the way out.
                {move || {
                    let op = store.operator.get();
                    store.caps.get().map(|c| {
                        let (word, cls) = if op { ("admin token in use", "warn") }
                            else if c.passkey_enabled() || c.oidc_enabled() { ("signed in", "pass") }
                            else if c.auth_enabled() { ("signed in by token", "pass") }
                            else { ("no login on this machine", "") };
                        view! {
                            <span class="who">
                                <span class=format!("lamp {cls}") aria-hidden="true"></span>{word}
                            </span>
                        }
                    })
                }}
                <button class="rail-out" on:click=move |_| logout()>"Log out"</button>
            </div>
        </nav>
    }
}

/// Whether the API answers, and which garmr this is. It stands at the foot of the
/// rail, and in the bar along the bottom where the rail is a drawer.
#[component]
fn Health() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="health">
            {move || {
                let (cls, lamp, word) = if !store.errors.get().is_empty() {
                    ("sb-err", "lamp bad", "request failed")
                } else if store.api_ok.get() {
                    ("sb-ok", "lamp pass", "connected")
                } else {
                    ("sb-wait", "lamp", "connecting…")
                };
                view! { <span class=cls><span class=lamp aria-hidden="true"></span>{word}</span> }
            }}
            {move || store.caps.get().map(|c| {
                let air = c.airgap();
                let role = c.ha_role();
                view! {
                    <span>{format!("garmr {}", c.backend_version())}</span>
                    // One server on its own is the writer, and there is nothing to say
                    // about it. A copy that refuses every change has to say so.
                    {(role == "follower").then(|| view! {
                        <span>
                            {crate::status::humanize(&role)}
                            <ui::InfoPopover heading="A read-only copy"
                                body="This server follows another one, or was restored from a backup. It shows everything and changes nothing. It never starts to accept changes on its own: somebody has to promote it, and that is written to the audit ledger."/>
                        </span>
                    })}
                    {air.then(|| view! {
                        <span class="sb-air">
                            "Air-gapped"
                            {ui::help_tip("garmr makes no calls to the internet: no hosted model, no threat feeds, no email or webhooks, no update checks. Models on your own network keep working.")}
                        </span>
                    })}
                }
            })}
        </div>
    }
}

/// One destination in the rail, with a capability badge when its plane is off.
fn nav_item(store: Store, area: Area) -> impl IntoView {
    let active = move || store.nav.view.get().area() == Some(area);
    // If the area's gating feature is disabled, badge it (but keep it clickable —
    // the area still explains what to configure).
    let badge = move || {
        area.gating_feature().and_then(|f| {
            store.caps.get().and_then(|c| {
                let fs = c.feature(f);
                (fs.state == "disabled").then(|| view! { <span class="nav-off">"off"</span> })
            })
        })
    };
    // Setup that is left to do is marked where it is done.
    let unfinished = move || area == Area::System && setup_left(store);
    // A real <a>, so an analyst can middle-click an area into a new tab and copy
    // its link — gestures a router-calling <button> silently swallowed.
    view! {
        <ui::ViewLink view=area.home() class="navbtn" active=Signal::derive(active)>
            {icons::icon(icons::area(area))}
            <span class="navbtn-label" title=area.blurb()>{area.label()}</span>
            {badge}
            {move || unfinished().then(|| view! {
                <span class="nav-todo" title="Setup is not finished">
                    <span class="lamp warn" aria-hidden="true"></span>
                    <span class="vh">", setup is not finished"</span>
                </span>
            })}
        </ui::ViewLink>
    }
}

#[component]
pub fn TopBar() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <header class="topbar">
            // The drawer's only affordance. CSS hides it at desktop widths, where
            // the rail is permanently on screen; below the breakpoint it is the
            // one thing standing between the operator and unreachable navigation.
            <button class="iconbtn nav-toggle" id="nav-toggle"
                aria-controls="primary-nav"
                aria-expanded=move || store.nav_open.get().to_string()
                aria-label="Open navigation menu"
                on:click=move |_| store.nav_open.update(|o| *o = !*o)>
                {icons::icon(icons::MENU)}
            </button>
            <Breadcrumbs/>
            <button class="cmd-trigger" title="Search & commands (Ctrl/Cmd-K)"
                on:click=move |_| store.cmd_open.set(true)>
                {icons::icon(icons::SEARCH)}
                <span class="cmd-text">"Search investigations, users, apps, events…"</span>
                <kbd>"Ctrl K"</kbd>
            </button>
            <TimePicker/>
            <ThemeToggle/>
        </header>
    }
}

#[component]
fn Breadcrumbs() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <nav class="crumbs" aria-label="Breadcrumb">
            {move || {
                let v = store.nav.view.get();
                let area = v.area();
                let is_detail = area.map(|a| a.home() != v).unwrap_or(true);
                view! {
                    <ui::ViewLink view=View::CommandCenter class="crumb">"garmr"</ui::ViewLink>
                    {area.map(|a| {
                        let home = a.home();
                        view! {
                            <span class="crumb-sep" aria-hidden="true">"/"</span>
                            <ui::ViewLink view=home.clone() class="crumb"
                                active=Signal::derive(move || !is_detail)>
                                {a.label()}
                            </ui::ViewLink>
                        }
                    })}
                    {is_detail.then(|| view! {
                        <span class="crumb-sep" aria-hidden="true">"/"</span>
                        <span class="crumb current">{v.title()}</span>
                    })}
                }
            }}
        </nav>
    }
}

/// The global time-range picker, on the pages it governs (see
/// [`timerange::governs`]). Live / presets / an absolute range.
#[component]
fn TimePicker() -> impl IntoView {
    let store = expect_context::<Store>();
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let show_custom = RwSignal::new(false);
    let err = RwSignal::new(Option::<timerange::RangeError>::None);

    // Restore the range from the URL — on first load, on reload, and on browser
    // Back/Forward (the popstate handler republishes `nav.query`). Without this
    // the picker was memory-only: a shared link showed a colleague a different
    // window of time than the one being discussed.
    Effect::new(move |_| {
        if let Some(tr) = timerange::read_param(&store.nav.query.get()) {
            if tr != store.time_range.get_untracked() {
                store.time_range.set(tr);
            }
        }
    });

    // Every change publishes to the URL, so the range is shareable and survives a
    // reload. Views that read `time_range` re-run on the signal, so dependent data
    // refreshes without a manual reload.
    let apply = move |tr: TimeRange| {
        store.time_range.set(tr);
        err.set(None);
        let q = timerange::write_param(&store.nav.query.get_untracked(), tr);
        store.nav.set_query(q);
    };
    let apply_custom = move || {
        let (rf, rt) = (from.get_untracked(), to.get_untracked());
        match timerange::validate_custom(&rf, &rt, api::parse_local(&rf), api::parse_local(&rt)) {
            Ok(tr) => {
                apply(tr);
                show_custom.set(false);
            }
            // Previously this branch did nothing at all — the operator pressed
            // Apply and the console silently ignored them.
            Err(e) => err.set(Some(e)),
        }
    };

    // The picker governs only the time-aware areas. Where it does nothing, it is
    // hidden rather than left implying a filter that is not applied.
    // A memo, so that changing the range does not build the picker anew and take
    // the focus from the button that was just pressed.
    let applies = Memo::new(move |_| {
        store
            .nav
            .view
            .get()
            .area()
            .map(|a| timerange::governs(a.label(), &store.nav.query.get()))
            .unwrap_or(false)
    });

    view! {
        {move || {
            if !applies.get() { return ().into_any(); }
            view! {
        <div class="timebar" role="group" aria-label="Time range">
            // A preset is named by its own pressed button; only a custom range
            // needs spelling out.
            {move || matches!(store.time_range.get(), TimeRange::Absolute(..)).then(|| view! {
                <span class="tb-label">{store.time_range.get().label()}</span>
            })}
            <span class="tb-presets">
            <button class="chip" class:active=move || store.time_range.get() == TimeRange::Live
                aria-pressed=move || (store.time_range.get() == TimeRange::Live).to_string()
                on:click=move |_| apply(TimeRange::Live)>"Live"</button>
            {[(24u32, "24h"), (72, "3d"), (168, "7d"), (720, "30d")].into_iter().map(|(h, l)| {
                let active = move || store.time_range.get() == TimeRange::Last(h);
                view! {
                    <button class="chip" class:active=active
                        aria-pressed=move || active().to_string()
                        on:click=move |_| apply(TimeRange::Last(h))>{l}</button>
                }
            }).collect_view()}
            <button class="chip" class:active=move || show_custom.get()
                aria-expanded=move || show_custom.get().to_string()
                on:click=move |_| show_custom.update(|v| *v = !*v)>"Choose…"</button>
            </span>
            {move || show_custom.get().then(|| view! {
                <span class="tb-custom">
                    <input type="datetime-local" aria-label="Range start (local time)"
                        aria-invalid=move || err.get().is_some().to_string()
                        aria-describedby="tr-err"
                        prop:value=move || from.get()
                        on:input=move |ev| { from.set(event_target_value(&ev)); err.set(None); }/>
                    "to"
                    <input type="datetime-local" aria-label="Range end (local time)"
                        aria-invalid=move || err.get().is_some().to_string()
                        aria-describedby="tr-err"
                        prop:value=move || to.get()
                        on:input=move |ev| { to.set(event_target_value(&ev)); err.set(None); }/>
                    <button class="btn primary" on:click=move |_| apply_custom()>"Apply range"</button>
                    // Times are entered and displayed in the browser's zone; say so
                    // rather than leaving the operator to guess against UTC data.
                    <span class="dimtext tz-note">{when::zone_label()}</span>
                </span>
            })}
            <span id="tr-err" role="alert" class="tr-err">
                {move || err.get().map(|e| e.message())}
            </span>
        </div>
            }.into_any()
        }}
    }
}

/// The light/dark switch. [`theme::apply`] paints the choice and remembers it.
#[component]
fn ThemeToggle() -> impl IntoView {
    let now = RwSignal::new(theme::current());
    let toggle = move || {
        let next = now.get_untracked().other();
        theme::apply(next);
        now.set(next);
    };
    view! {
        <button class="theme-toggle" aria-label=move || now.get().switch_name()
            on:click=move |_| toggle()>
            {move || now.get().switch_label()}
        </button>
    }
}

/// The bar along the bottom of a narrow window, where the rail is off-screen.
#[component]
pub fn StatusBar() -> impl IntoView {
    view! { <footer class="statusbar"><Health/></footer> }
}

/// A request that failed is said on every page, not only in the view that made it.
#[component]
pub fn ErrorStrip() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div role="alert">
            {move || store.errors.get().first().map(|(src, e)| view! {
                <div class="strip bad">
                    <span class="lamp bad" aria-hidden="true"></span>
                    <span class="grow">{format!("Reading {src} failed: {}", api::clean(e))}</span>
                </div>
            })}
        </div>
    }
}

/// Transient toasts for the newest activity-center entries; the full feed opens
/// from the command palette / System.
#[component]
pub fn ActivityToast() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="toasts" aria-live="polite">
            {move || {
                store.activity.get().into_iter().take(3).map(|a| {
                    let cls = if a.ok { "pass" } else { "bad" };
                    view! {
                        <div class=format!("toast {cls}")>
                            <div class="row">
                                <span class=format!("pill {cls}")>{if a.ok { "done" } else { "failed" }}</span>
                                <strong>{a.title}</strong>
                                <span class="mono dimtext">{a.at}</span>
                            </div>
                            {(!a.detail.is_empty()).then(|| view! { <div class="dimtext">{api::clean(&a.detail)}</div> })}
                            {a.audit.map(|id| ui::audit_ref(&id))}
                        </div>
                    }
                }).collect_view()
            }}
        </div>
    }
}

/// End the passkey session then bounce to the login page (a no-op on token-only
/// deployments).
fn logout() {
    leptos::task::spawn_local(async {
        let _ = api::post("/auth/logout", serde_json::Value::Null, None).await;
        if let Some(w) = web_sys::window() {
            let _ = w.location().set_href("/login");
        }
    });
}

/// Is first-run setup unfinished, and is this somebody who can finish it? For a
/// read-only viewer the reminder would be pure noise.
fn setup_left(store: Store) -> bool {
    let may_administer = store
        .caps
        .get()
        .map(|c| c.writes_enabled() && !c.read_only())
        .unwrap_or(false);
    crate::setup::show_setup_banner(store.setup_complete.get(), may_administer)
}

/// A reminder that first-run setup is unfinished.
///
/// Non-blocking on purpose: an operator with an incomplete setup still needs the
/// console to investigate with. It stands on the page one starts from; elsewhere
/// the mark on the System entry is enough. It disappears the moment setup
/// completes.
#[component]
pub fn SetupBanner() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        {move || {
            if store.nav.view.get() != View::CommandCenter || !setup_left(store) {
                return ().into_any();
            }
            view! {
                <div class="strip warn" role="status">
                    <span class="lamp warn" aria-hidden="true"></span>
                    <span class="grow">
                        "Setup is not finished. garmr works, but may miss things or be hard to restore."
                    </span>
                    <button class="btn sm" on:click=move |_| {
                        store.nav.go(Area::System.home());
                        store.nav.set_query("tab=setup".to_string());
                    }>"Finish setup"</button>
                </div>
            }
            .into_any()
        }}
    }
}
