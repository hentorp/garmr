// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! The design-system primitives — one place for the reserved severity/status
//! vocabulary, evidence/audit references, and the non-happy-path states (empty,
//! error, loading, disabled, degraded). Every view composes these so the same
//! concept looks the same everywhere and colour is always paired with a text
//! label (never colour-alone — WCAG 1.4.1).

use leptos::prelude::*;
use wasm_bindgen::JsCast;

use std::rc::Rc;

use crate::caps::FeatureState;
use crate::{api, icons, status};

/// A labelled status pill (reserved class + its own text). The atom of the
/// severity/status/confidence system.
pub fn pill(class: &str, label: impl Into<String>) -> AnyView {
    let label = label.into();
    // Nothing to say is a dash, not a badge around one.
    if label == "—" {
        return view! { <span class="dimtext">"—"</span> }.into_any();
    }
    view! { <span class=format!("pill {class}")>{label}</span> }.into_any()
}

/// Severity → labelled pill (critical/high/warning/info/…).
pub fn sev_badge(sev: &str) -> AnyView {
    let s = if sev.is_empty() { "—" } else { sev };
    pill(status::severity_class(sev), s.to_string())
}

/// How far garmr has come in learning what is usual for an account or a program.
pub fn baseline_badge(state: &str) -> AnyView {
    let words = match state {
        "Trusted" => "learned",
        "Candidate" => "still learning",
        "Suspicious" => "set aside",
        "" => "—",
        other => other,
    };
    pill(status::baseline_class(state), words)
}

/// Investigation / action lifecycle state → labelled pill, in words.
pub fn state_badge(state: &str) -> AnyView {
    pill(status::state_class(state), status::state_label(state))
}

/// A confidence indicator: a bar plus its own percentage text.
pub fn confidence(v: f64) -> AnyView {
    let pct = (v.clamp(0.0, 1.0) * 100.0).round() as i64;
    view! {
        <span class="conf" title=format!("{pct}% sure")>
            <span class="bar"><i style=format!("width:{pct}%")></i></span>
            <span class="mono dimtext">{format!("{pct}%")}</span>
        </span>
    }
    .into_any()
}

/// An audit-ledger reference (a short token that ties an action to the
/// tamper-evident ledger). Rendered mono + tagged so it reads as evidence.
pub fn audit_ref(id: &str) -> AnyView {
    if id.is_empty() {
        return view! { <span class="dimtext">"not in the audit ledger"</span> }.into_any();
    }
    let short: String = id.chars().take(16).collect();
    view! {
        <span class="auditref" title=format!("audit ledger record {id}")>
            <span class="auditref-k">"audit"</span>
            <span class="mono">{short}</span>
        </span>
    }
    .into_any()
}

/// The empty state — no data (distinct from an error).
pub fn empty(msg: impl Into<String>) -> AnyView {
    let msg = msg.into();
    // A polite live region: a screen-reader user hears "no results" when a filter
    // empties a list, instead of silence they have to go looking for.
    view! { <div class="state empty" role="status" aria-live="polite">
    <span class="state-glyph" aria-hidden="true"><span class="lamp"></span></span><span>{msg}</span></div> }
    .into_any()
}

/// The error state.
pub fn error_box(msg: impl Into<String>) -> AnyView {
    let msg = api::clean(&msg.into());
    // assertive: a failure interrupts, because continuing to read a stale screen
    // is worse than the interruption.
    view! { <div class="state error" role="alert" aria-live="assertive">
    <span class="state-glyph" aria-hidden="true"><span class="lamp bad"></span></span><span>{msg}</span></div> }
    .into_any()
}

/// The loading state.
pub fn loading(msg: impl Into<String>) -> AnyView {
    let msg = msg.into();
    view! { <div class="state loading" role="status" aria-live="polite">
    <span class="spinner" aria-hidden="true"></span><span>{msg}</span></div> }
    .into_any()
}

/// A feature-disabled / not-configured panel: explains exactly what is missing
/// rather than showing a broken control. Used whenever a capability is off.
pub fn disabled_panel(title: &str, fs: &FeatureState) -> AnyView {
    let title = title.to_string();
    let label = fs.label().to_string();
    let cls = fs.class();
    let reason = fs
        .reason
        .clone()
        .unwrap_or_else(|| "This server does not have it.".into());
    view! {
        <div class="disabled-panel">
            <div class="row">
                <strong>{title}</strong>
                {pill(cls, label)}
            </div>
            <p class="dimtext">{reason}</p>
        </div>
    }
    .into_any()
}

/// A small metric tile: a label, a big value, the lamp of its state beside the
/// value, and optionally somewhere to go. The dashboard atom.
pub fn metric(
    k: impl Into<String>,
    v: impl Into<String>,
    cls: &'static str,
    on_click: Option<Box<dyn Fn()>>,
) -> AnyView {
    let k = k.into();
    let v = v.into();
    // The shape of the lamp says the state to the eye; a screen reader gets words.
    let said = match cls {
        "pass" => "all well",
        "warn" => "worth a look",
        "bad" => "needs attention",
        // No verdict to give: the number stands alone.
        _ => "",
    };
    let inner = move || {
        view! {
            <div class="k">{k.clone()}</div>
            <div class="v">
                {(!said.is_empty()).then(|| view! { <span class=format!("lamp {cls}") aria-hidden="true"></span> })}
                <span class="n">{v.clone()}</span>
                {(!said.is_empty()).then(|| view! { <span class="vh">{format!(", {said}")}</span> })}
            </div>
        }
    };
    match on_click.map(Rc::<dyn Fn()>::from) {
        Some(cb) => {
            let cb_kb = cb.clone();
            // A clickable tile is a real button to assistive tech: focusable and
            // operable with Enter/Space, not a mouse-only div (WCAG 2.1.1).
            view! {
                <div class="tile click" role="button" tabindex="0"
                    on:click=move |_| { let f = &*cb; f(); }
                    on:keydown=move |ev| {
                        let key = ev.key();
                        if key == "Enter" || key == " " {
                            ev.prevent_default();
                            let f = &*cb_kb; f();
                        }
                    }>
                    {inner()}
                </div>
            }
            .into_any()
        }
        None => view! { <div class="tile">{inner()}</div> }.into_any(),
    }
}

/// The label of a button that fetches again: the circling arrow and the word.
pub fn refresh_label(word: &'static str) -> AnyView {
    view! { {icons::icon(icons::REFRESH)}<span>{word}</span> }.into_any()
}

/// A page header: the area/view title + its one-line purpose, so the screen is
/// self-describing.
pub fn page_header(title: impl Into<String>, blurb: impl Into<String>) -> AnyView {
    let title = title.into();
    let blurb = blurb.into();
    view! {
        <div class="page-header">
            <h1>{title}</h1>
            {(!blurb.is_empty()).then(|| view! { <div class="sub">{blurb}</div> })}
        </div>
    }
    .into_any()
}

/// A number with its noun: "1 event", "57 events".
pub fn count(n: i64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A key/value detail row list from pairs.
pub fn kv_list(pairs: Vec<(&'static str, String)>) -> AnyView {
    view! {
        <dl class="fields">
            {pairs.into_iter().map(|(k, v)| view! {
                <dt>{k}</dt><dd>{api::clean(&v)}</dd>
            }).collect_view()}
        </dl>
    }
    .into_any()
}

/// A list of facts whose values are more than words: a time, a link, a badge.
pub fn facts(pairs: Vec<(String, AnyView)>) -> AnyView {
    view! {
        <dl class="fields">
            {pairs.into_iter().map(|(k, v)| view! { <dt>{k}</dt><dd>{v}</dd> }).collect_view()}
        </dl>
    }
    .into_any()
}

/// The ATT&CK labels of a rule: techniques lead to the page that explains them.
pub fn attack_tags(tags: &[String]) -> AnyView {
    view! {
        <span class="tags">{tags.iter().map(|t| match crate::event::attack(t) {
            (name, Some(page)) => view! {
                <a class="tag" href=page target="_blank" rel="noopener noreferrer"
                    title="Read about this technique at MITRE ATT&CK (new tab)">{name}</a>
            }.into_any(),
            (name, None) => view! { <span class="tag">{name}</span> }.into_any(),
        }).collect_view()}</span>
    }
    .into_any()
}

/// A degraded/info banner (e.g. "the model is fenced by air-gap").
pub fn banner(class: &str, msg: impl Into<String>) -> AnyView {
    let msg = msg.into();
    view! { <div class=format!("banner {class}")>{msg}</div> }.into_any()
}

/// Which way a help bubble opens so that nothing cuts it off: a class for the edge
/// the trigger is close to, or nothing in the middle of the page. `top` is the
/// room above the trigger inside what scrolls, the other two are in the window.
fn tip_side(left: f64, right: f64, top: f64, width: f64) -> &'static str {
    const REACH: f64 = 170.0;
    match (top < 220.0, left < REACH, width - right < REACH) {
        (false, false, false) => "",
        (false, true, _) => "from-left",
        (false, false, true) => "from-right",
        (true, false, false) => "below",
        (true, true, _) => "below from-left",
        (true, false, true) => "below from-right",
    }
}

/// [`tip_side`] for the element an event was raised on.
fn side_of(target: Option<web_sys::EventTarget>) -> &'static str {
    let rect = target
        .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
        .map(|e| {
            let ceiling = e.closest("main").ok().flatten();
            let ceiling = ceiling.map_or(0.0, |m| m.get_bounding_client_rect().top());
            let r = e.get_bounding_client_rect();
            (r.left(), r.right(), r.top() - ceiling)
        });
    let width = web_sys::window()
        .and_then(|w| w.inner_width().ok())
        .and_then(|w| w.as_f64());
    match (rect, width) {
        (Some((left, right, top)), Some(w)) => tip_side(left, right, top, w),
        _ => "",
    }
}

/// A small "?" affordance that reveals a one- or two-sentence explanation on
/// hover, keyboard focus, or tap. The help text is *also* the trigger's
/// accessible name, so screen-reader users get the explanation without needing
/// the visual bubble, and it is never the only place the information lives. For
/// richer help (a heading, consequences, a docs link) use [`InfoPopover`].
pub fn help_tip(text: impl Into<String>) -> AnyView {
    let text = text.into();
    let name = text.clone();
    let side = RwSignal::new("");
    view! {
        <button type="button" class=move || format!("helptip {}", side.get()) aria-label=name
            on:pointerenter=move |ev| side.set(side_of(ev.current_target()))
            on:focus=move |ev| side.set(side_of(ev.current_target()))>
            <span class="helptip-glyph" aria-hidden="true">"?"</span>
            <span class="helptip-bubble" role="tooltip" aria-hidden="true">{text}</span>
        </button>
    }
    .into_any()
}

/// A click/keyboard-activated help popover: an "i" trigger that opens a small
/// dialog with a heading, an explanation, and an optional docs link. Closes on
/// Escape or an outside click, moves focus into the dialog on open, and restores
/// nothing the caller relies on. Use for explanations that need more than a
/// sentence — consequences, security implications, dependencies.
#[component]
pub fn InfoPopover(
    #[prop(into)] heading: String,
    #[prop(into)] body: String,
    #[prop(optional)] doc: Option<String>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let side = RwSignal::new("");
    let close_ref = NodeRef::<leptos::html::Button>::new();
    // Move focus onto the close button when the dialog opens, so keyboard and
    // screen-reader users land inside it and Escape/Tab behave predictably.
    Effect::new(move |_| {
        if open.get() {
            if let Some(btn) = close_ref.get() {
                let _ = btn.focus();
            }
        }
    });
    let head_btn = heading.clone();
    view! {
        <span class="infopop-wrap">
            <button type="button" class="helpbtn" aria-haspopup="dialog"
                aria-expanded=move || open.get().to_string()
                aria-label=format!("More about {head_btn}")
                on:click=move |ev| {
                    side.set(side_of(ev.current_target()));
                    open.update(|o| *o = !*o);
                }>
                <span aria-hidden="true">"i"</span>
            </button>
            {move || {
                if !open.get() {
                    return None;
                }
                let (h, b, d) = (heading.clone(), body.clone(), doc.clone());
                let h_label = h.clone();
                Some(view! {
                    <div class="infopop-scrim" on:click=move |_| open.set(false)></div>
                    <div class=format!("infopop {}", side.get_untracked()) role="dialog" aria-label=h_label tabindex="-1"
                        on:keydown=move |ev| { if ev.key() == "Escape" { open.set(false); } }>
                        <div class="infopop-head">
                            <strong>{h}</strong>
                            <button type="button" class="iconbtn sm" node_ref=close_ref
                                aria-label="Close" on:click=move |_| open.set(false)>{icons::icon(icons::CLOSE)}</button>
                        </div>
                        <p class="infopop-body">{b}</p>
                        {d.map(|href| view! {
                            <a class="infopop-doc" href=href target="_blank" rel="noopener">"Documentation (new tab)"</a>
                        })}
                    </div>
                })
            }}
        </span>
    }
}

/// A modal confirmation for a consequential action.
///
/// Rendered inline by the view that owns the action, driven by a local
/// `RwSignal<Option<ConfirmSpec>>`: setting the signal opens the dialog, and the
/// operator's answer runs `on_confirm` or simply clears it. Keeping the callback
/// at the call site (rather than storing it in a global signal) avoids boxing a
/// non-`Send` closure into shared state.
///
/// Dialog semantics are the point: `role="dialog"` + `aria-modal`, a label tied
/// to the heading, focus moved in on open and restored to the invoking element on
/// close, Tab cycling confined to the dialog, and Escape to cancel. The most
/// disruptive actions additionally require the operator to type an exact phrase,
/// so muscle memory cannot carry them through.
#[component]
pub fn ConfirmDialog<F>(
    spec: RwSignal<Option<crate::confirm::ConfirmSpec>>,
    on_confirm: F,
) -> impl IntoView
where
    F: Fn() + Copy + Send + Sync + 'static,
{
    let typed = RwSignal::new(String::new());
    // Remember what had focus so it can be handed back on close.
    let opener = StoredValue::new_local(None::<web_sys::HtmlElement>);

    Effect::new(move |_| {
        let open = spec.get().is_some();
        let doc = web_sys::window().and_then(|w| w.document());
        if open {
            if let Some(d) = doc.as_ref() {
                opener.set_value(
                    d.active_element()
                        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok()),
                );
                if let Some(el) = d
                    .get_element_by_id("confirm-dialog")
                    .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
                {
                    let _ = el.focus();
                }
            }
            typed.set(String::new());
        } else if let Some(el) = opener.get_value() {
            let _ = el.focus();
        }
    });

    let close = move || spec.set(None);

    view! {
        {move || spec.get().map(|s| {
            let ready = { let s = s.clone(); move || s.typed_input_ok(&typed.get()) };
            let phrase = s.typed_phrase.clone();
            let confirm_cls = if s.danger { "btn primary danger" } else { "btn primary" };
            view! {
                <div class="cmd-scrim confirm-scrim" on:click=move |_| close()></div>
                <div class="confirm-modal" id="confirm-dialog" tabindex="-1"
                    role="dialog" aria-modal="true" aria-labelledby="confirm-title"
                    aria-describedby="confirm-body"
                    on:keydown=move |ev: web_sys::KeyboardEvent| {
                        if ev.key() == "Escape" { ev.stop_propagation(); close(); }
                        // Confine Tab to the dialog: a modal the keyboard can walk
                        // out of is not modal.
                        if ev.key() == "Tab" {
                            if let Some(d) = web_sys::window().and_then(|w| w.document()) {
                                let f = d.query_selector_all(
                                    "#confirm-dialog button:not([disabled]), #confirm-dialog input"
                                ).ok();
                                if let Some(list) = f {
                                    let n = list.length();
                                    if n > 0 {
                                        let first = list.item(0).and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
                                        let last = list.item(n - 1).and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
                                        let active = d.active_element();
                                        let is = |a: &Option<web_sys::Element>, b: &Option<web_sys::HtmlElement>| {
                                            match (a, b) { (Some(x), Some(y)) => x == y.as_ref(), _ => false }
                                        };
                                        if ev.shift_key() && is(&active, &first) {
                                            ev.prevent_default();
                                            if let Some(l) = last { let _ = l.focus(); }
                                        } else if !ev.shift_key() && is(&active, &last) {
                                            ev.prevent_default();
                                            if let Some(f) = first { let _ = f.focus(); }
                                        }
                                    }
                                }
                            }
                        }
                    }>
                    <h2 id="confirm-title">{s.title.clone()}</h2>
                    <div id="confirm-body">
                        {s.reversible.is_irreversible().then(|| view! {
                            <div class="banner warn" role="alert">
                                <strong>"This cannot be undone."</strong>
                            </div>
                        })}
                        <p>{s.what_changes.clone()}</p>
                        <dl class="fields">
                            <dt>"Applies to"</dt><dd><strong>{s.target.clone()}</strong></dd>
                            {(!s.reversible.is_irreversible()).then(|| view! {
                                <dt>"Can it be undone?"</dt><dd>{s.reversible.text()}</dd>
                            })}
                            {s.restart_required.then(|| view! {
                                <dt>"When"</dt><dd>"At garmr's next restart."</dd>
                            })}
                        </dl>
                        <p class="dimtext">{s.authz_note.clone()}</p>
                        {phrase.map(|p| {
                            let p2 = p.clone();
                            view! {
                                <label class="confirm-typed">
                                    <span>"Type "<code>{p.clone()}</code>" to confirm"</span>
                                    <input type="text" autocomplete="off" spellcheck="false"
                                        aria-label=format!("Type {p2} to confirm")
                                        prop:value=move || typed.get()
                                        on:input=move |ev| typed.set(event_target_value(&ev))/>
                                </label>
                            }
                        })}
                    </div>
                    <div class="confirm-actions row">
                        <button class="btn" on:click=move |_| close()>"Cancel"</button>
                        <button class=confirm_cls prop:disabled=move || !ready()
                            on:click=move |_| { on_confirm(); close(); }>
                            {s.confirm_label.clone()}
                        </button>
                    </div>
                </div>
            }
        })}
    }
}

/// A real link to an in-app destination.
///
/// Renders an `<a href>` carrying the destination's actual URL, and intercepts
/// only the plain left click to keep SPA routing. Ctrl/Cmd/Shift-click, middle
/// click, "Open in new tab" and "Copy link address" all fall through to the
/// browser, because the href is genuine. That is the whole point: an analyst
/// pivoting through an investigation opens things in tabs, and a `<button>` that
/// calls a router silently breaks every one of those gestures.
///
/// The global time range rides along, so a link copied out of a narrowed
/// investigation reproduces that window.
#[component]
pub fn ViewLink(
    view: crate::route::View,
    #[prop(optional, into)] class: String,
    /// Reactive "this is the current destination" state, appended as `active`
    /// and exposed to assistive tech as `aria-current="page"`.
    #[prop(optional, into)]
    active: Signal<bool>,
    children: Children,
) -> impl IntoView {
    let store = expect_context::<crate::Store>();
    let target = view.clone();
    let href = move || {
        let base = target.to_path();
        match crate::route::param_of(&store.nav.query.get(), crate::timerange::PARAM) {
            Some(t) => format!("{base}?{}={t}", crate::timerange::PARAM),
            None => base,
        }
    };
    let go = view.clone();
    let cls = move || {
        if active.get() {
            format!("{class} active")
        } else {
            class.clone()
        }
    };
    view! {
        <a class=cls href=href
            aria-current=move || active.get().then_some("page")
            on:click=move |ev: web_sys::MouseEvent| {
                // Let the browser handle any gesture that means "somewhere else":
                // a new tab, a new window, a download.
                if ev.ctrl_key() || ev.meta_key() || ev.shift_key() || ev.alt_key()
                    || ev.button() != 0 {
                    return;
                }
                ev.prevent_default();
                store.nav.go(go.clone());
            }>
            {children()}
        </a>
    }
}

/// Confine Tab and Shift-Tab to the element with `container_id`.
///
/// A modal the keyboard can walk out of is not modal: focus lands on the page
/// behind it, which a sighted mouse user never notices and a screen-reader user
/// cannot recover from. Call this from the container's `on:keydown`.
pub fn trap_tab(ev: &web_sys::KeyboardEvent, container_id: &str) {
    if ev.key() != "Tab" {
        return;
    }
    let Some(d) = web_sys::window().and_then(|w| w.document()) else {
        return;
    };
    let sel = format!(
        "#{container_id} button:not([disabled]), #{container_id} input, \
         #{container_id} select, #{container_id} textarea, #{container_id} a[href], \
         #{container_id} [tabindex]:not([tabindex='-1'])"
    );
    let Ok(list) = d.query_selector_all(&sel) else {
        return;
    };
    let n = list.length();
    if n == 0 {
        return;
    }
    let el = |i: u32| {
        list.item(i)
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
    };
    let (first, last) = (el(0), el(n - 1));
    let active = d.active_element();
    let is = |a: &Option<web_sys::Element>, b: &Option<web_sys::HtmlElement>| match (a, b) {
        (Some(x), Some(y)) => x == y.as_ref(),
        _ => false,
    };
    if ev.shift_key() && is(&active, &first) {
        ev.prevent_default();
        if let Some(l) = last {
            let _ = l.focus();
        }
    } else if !ev.shift_key() && is(&active, &last) {
        ev.prevent_default();
        if let Some(f) = first {
            let _ = f.focus();
        }
    }
}

/// Move focus into `container_id` when a surface opens, and back to whatever had
/// it when the surface closes. Returns nothing; call it inside an `Effect`.
pub fn manage_modal_focus(
    open: bool,
    container_id: &'static str,
    opener: StoredValue<Option<web_sys::HtmlElement>, LocalStorage>,
) {
    let Some(d) = web_sys::window().and_then(|w| w.document()) else {
        return;
    };
    if open {
        opener.set_value(
            d.active_element()
                .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok()),
        );
        if let Some(el) = d
            .get_element_by_id(container_id)
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = el.focus();
        }
    } else if let Some(el) = opener.get_value() {
        let _ = el.focus();
    }
}

#[cfg(test)]
mod tests {
    use super::tip_side;

    /// A help text beside the right-hand edge used to run out of the window.
    #[test]
    fn help_opens_away_from_the_edge_it_is_close_to() {
        let width = 1440.0;
        assert_eq!(tip_side(700.0, 717.0, 500.0, width), "");
        assert_eq!(tip_side(40.0, 57.0, 500.0, width), "from-left");
        assert_eq!(tip_side(1400.0, 1417.0, 500.0, width), "from-right");
        assert_eq!(tip_side(700.0, 717.0, 60.0, width), "below");
        assert_eq!(tip_side(1400.0, 1417.0, 60.0, width), "below from-right");
    }
}
