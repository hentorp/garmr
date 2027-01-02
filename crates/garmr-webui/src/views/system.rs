// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! System — the operational and governance surface in one place: the first-run
//! setup checklist, audit-ledger verification, the versioned registry
//! (models/prompts/toolsets/detector configs), the Configuration Center
//! (effective values + staged edits → validate → apply, saved as versioned
//! revisions with rollback), security posture / HA / air-gap, operator access
//! (operator token, passkeys, scoped API credentials, write-only secrets), and
//! the model provider with a real connection test.

use std::collections::HashMap;

use leptos::prelude::*;
use serde_json::Value;

use crate::confirm::{self as confirm_mod, ApplyGate, ConfirmSpec, Reversibility, Validation};
use crate::route::Area;
use crate::setup::{self, SetupAction};
use crate::{api, ui, when, Store};

const TABS: [(&str, &str); 8] = [
    ("setup", "Setup"),
    ("health", "Health & alerts"),
    ("access", "Access"),
    ("llm", "Language model"),
    ("config", "Configuration"),
    ("posture", "Security"),
    ("audit", "Audit ledger"),
    ("registry", "Versions"),
];

pub fn view(store: Store) -> impl IntoView {
    // While first-run setup is unfinished the checklist is the most useful thing
    // in System, so it becomes the default landing tab; once complete, the normal
    // default returns rather than nagging forever.
    let tab = move || {
        super::known_tab(
            store.nav.param("tab"),
            &TABS,
            setup::default_system_tab(store.setup_complete.get()),
        )
    };
    let set_tab = move |t: &'static str| store.nav.set_query(format!("tab={t}"));
    view! {
        <div class="page">
            {ui::page_header("System", Area::System.blurb())}
            {super::tabs(&TABS, tab(), set_tab)}
            {move || {
                let t = tab();
                let body = match t.as_str() {
                    "setup" => setup_tab(store),
                    "audit" => audit_tab(),
                    "registry" => registry_tab(),
                    "config" => config_tab(store),
                    "posture" => posture_tab(),
                    "access" => access_tab(store),
                    "llm" => llm_tab(store),
                    _ => health_tab(store),
                };
                super::tab_panel(&t, body)
            }}
        </div>
    }
}

/// First-run setup, from `/api/setup/status`: what is left to do, each with the way
/// to do it, and below it what is done. It says what is so now, each time it is
/// opened.
fn setup_tab(store: Store) -> AnyView {
    let setup = super::Fetch::new();
    setup.load("/api/setup/status".into());
    view! {
        <div>
            {move || {
                let Some(d) = setup.data.get() else {
                    if let Some(e) = setup.err.get() { return super::error_state(e); }
                    return ui::loading("loading…");
                };
                let complete = d.get("complete").and_then(Value::as_bool).unwrap_or(false);
                let steps = super::arr(&d, "steps");
                let (mut left, settled): (Vec<Value>, Vec<Value>) =
                    steps.into_iter().partition(is_left);
                let no_events = left.iter().any(|s| api::s(s, "id") == "data_sources");
                let no_model = settled
                    .iter()
                    .any(|s| api::s(s, "id") == "llm" && api::s(s, "status") == "info");
                // What garmr cannot do without comes first.
                left.sort_by_key(|s| !is_required(s));
                let say = match (complete, left.len()) {
                    (_, 0) => "Everything is set up.",
                    (true, _) if no_events => "garmr is ready, but no events arrive. This is left:",
                    (true, _) => "garmr works. This is worth doing too:",
                    (false, _) => "This is left before garmr is ready:",
                };
                view! {
                    <p class="lead">{say}</p>
                    {left.into_iter().map(|s| setup_step_card(store, &s)).collect_view()}
                    {(!settled.is_empty()).then(|| view! {
                        <section class="sect">
                            <h2>"In place"</h2>
                            <ul class="checks">{settled.into_iter().map(|s| settled_row(store, &s, no_model)).collect_view()}</ul>
                        </section>
                    })}
                }.into_any()
            }}
        </div>
    }.into_any()
}

/// Does this step wait for somebody?
///
/// The server never calls missing events a fault, since a new installation has
/// none. But without them garmr sees nothing, so they are not "in place" either.
fn is_left(step: &Value) -> bool {
    match api::s(step, "status").as_str() {
        "incomplete" | "failed" => true,
        "complete" => false,
        _ => api::s(step, "id") == "data_sources",
    }
}

fn is_required(step: &Value) -> bool {
    step.get("required").and_then(Value::as_bool) == Some(true)
}

/// A step that is left: what it is, and the way to do it.
fn setup_step_card(store: Store, s: &Value) -> AnyView {
    let (class, word) = match (api::s(s, "status").as_str(), is_required(s)) {
        ("failed", _) => ("bad", "does not work"),
        ("info", _) => ("warn", "nothing yet"),
        (_, true) => ("warn", "needed"),
        _ => ("dim", "recommended"),
    };
    // The login page cannot register a passkey before the server has them on, and
    // the step's own words say how that is done.
    let no_way_yet =
        api::s(s, "id") == "passkeys" && !store.caps.get().is_some_and(|c| c.passkey_enabled());
    view! {
        <div class="card setup-step">
            <div class="row">
                <strong>{api::s(s, "title")}</strong>
                {ui::pill(class, word)}
            </div>
            <p>{api::s(s, "detail")}</p>
            {(!no_way_yet).then(|| setup_action_view(store, setup::action_for(&api::s(s, "id"))))}
        </div>
    }
    .into_any()
}

/// A step that is done, or that is only told of. What is only told of keeps its way
/// on: the model to test, the self-test to run.
fn settled_row(store: Store, s: &Value, no_model: bool) -> AnyView {
    let done = api::s(s, "status") == "complete";
    let id = api::s(s, "id");
    // How garmr runs follows from the other steps, and a model that is not in use
    // cannot be tested.
    let nothing_to_do = done || id == "deployment_mode" || (id == "llm_reachable" && no_model);
    view! {
        <li>
            <span class=if done { "lamp pass" } else { "lamp" } aria-hidden="true"></span>
            <div>
                <strong>{api::s(s, "title")}</strong>
                <div class="dimtext">{api::s(s, "detail")}</div>
                {(!nothing_to_do).then(|| setup_action_view(store, setup::action_for(&id)))}
            </div>
        </li>
    }
    .into_any()
}

/// Is garmr itself all right, and can it reach anybody? What its own watch has
/// found, the channels it alerts on, and a test message to all of them.
fn health_tab(store: Store) -> AnyView {
    let f = super::Fetch::new();
    f.load("/api/operations".into());
    let busy = RwSignal::new(false);
    let answers = RwSignal::new(Option::<Result<Vec<Value>, api::ApiError>>::None);
    let test = move || {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        answers.set(None);
        leptos::task::spawn_local(async move {
            let r = api::send_post("/admin/notifications/test", serde_json::json!({})).await;
            busy.set(false);
            let r = r.map(|v| super::arr(&v, "channels"));
            let (ok, why) = match &r {
                Ok(channels) => (
                    channels
                        .iter()
                        .all(|c| c.get("delivered").and_then(Value::as_bool) == Some(true)),
                    String::new(),
                ),
                Err(e) => (false, e.to_string()),
            };
            store.log_activity("Test message sent", ok, why, None);
            answers.set(Some(r));
        });
    };
    view! {
        <div>
            {move || {
                let Some(d) = f.data.get() else {
                    if let Some(e) = f.err.get() { return super::error_state(e); }
                    return ui::loading("loading…");
                };
                let problems = super::arr(&d, "problems");
                let channels: Option<Vec<String>> = d.get("channels").and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|c| c.as_str().map(String::from)).collect());
                let quiet = problems.is_empty();
                let backups = d.get("backup").is_some_and(|b| !b.is_null());
                view! {
                    <section class="sect">
                        <h2>"Is garmr all right?"</h2>
                        {quiet.then(|| view! {
                            <div class="row"><span class="lamp pass" aria-hidden="true"></span>
                                <span>{if backups {
                                    "Yes. What arrives is stored, there is room on the disks, and housekeeping and backups run."
                                } else {
                                    "Yes. What arrives is stored, there is room on the disks, and housekeeping runs."
                                }}</span></div>
                        })}
                        {problems.into_iter().map(|p| {
                            let critical = api::s(&p, "severity") == "critical";
                            view! {
                                <div class=format!("banner {}", if critical { "bad" } else { "warn" })>
                                    <strong>{api::s(&p, "title")}</strong>
                                    <div>{api::clean(&api::s(&p, "detail"))}</div>
                                    <div>{api::s(&p, "action")}</div>
                                    <div class="dimtext">"Since "{when::when(&api::s(&p, "since"))}</div>
                                </div>
                            }
                        }).collect_view()}
                    </section>
                    {backup_section(d.get("backup"))}
                    <section class="sect">
                        <h2>"Where alerts go"</h2>
                        {match channels {
                            None => ui::empty("This server is a read-only copy and alerts nobody. The one it follows does."),
                            Some(c) if c.is_empty() => ui::banner("warn",
                                "Nowhere. When something happens, only those looking at this console will know. \
                                 Set up email (GARMR_SMTP_HOST, GARMR_SMTP_FROM, GARMR_SMTP_TO) or a webhook \
                                 (GARMR_WEBHOOK_URL) in garmr's environment file, and restart garmr."),
                            Some(c) => view! {
                                <div class="row">
                                    {c.into_iter().map(|c| ui::pill("dim", c)).collect_view()}
                                    <button class="btn" prop:disabled=move || busy.get() on:click=move |_| test()>
                                        {move || if busy.get() { "Sending…" } else { "Send a test message" }}
                                    </button>
                                </div>
                            }.into_any(),
                        }}
                        {move || answers.get().map(|r| match r {
                            Err(e) => super::error_state(e),
                            Ok(channels) => view! {
                                <ul class="plain">{channels.into_iter().map(|c| {
                                    let delivered = c.get("delivered").and_then(Value::as_bool).unwrap_or(false);
                                    view! {
                                        <li class="row">
                                            {ui::pill(if delivered { "pass" } else { "bad" }, api::s(&c, "channel"))}
                                            <span>{if delivered {
                                                "accepted it. Check that it also arrived.".to_string()
                                            } else {
                                                format!("refused it: {}", api::clean(&api::s(&c, "error")))
                                            }}</span>
                                        </li>
                                    }
                                }).collect_view()}</ul>
                            }.into_any(),
                        })}
                    </section>
                }.into_any()
            }}
        </div>
    }.into_any()
}

/// The scheduled backups, as `/api/operations` tells of them.
fn backup_section(backup: Option<&Value>) -> AnyView {
    let body = match backup.filter(|b| !b.is_null()) {
        None => ui::banner(
            "warn",
            "None are taken. If this disk fails, every event and case is gone. Turn them on with \
             interval_secs under [backup] in the configuration, and keep them on another disk.",
        ),
        Some(b) => {
            let hours = b.get("every_secs").and_then(Value::as_u64).unwrap_or(0) / 3600;
            let latest = match api::s(b, "latest") {
                l if l.is_empty() => "none yet".into(),
                l => when::text(&l),
            };
            let error = api::s(b, "error");
            let cold_left_out = b.get("cold_left_out").and_then(Value::as_bool) == Some(true);
            view! {
                <div>
                    {(!error.is_empty()).then(|| ui::banner("bad", format!("The latest one failed: {error}")))}
                    {ui::kv_list(vec![
                        ("Latest", latest),
                        ("Taken every", match hours {
                            0 => "hour or more often".into(),
                            1 => "hour".into(),
                            n => format!("{n} hours"),
                        }),
                        ("Kept in", api::s(b, "dir")),
                    ])}
                    <p class="dimtext">"To check one or to restore from it, run "<code>"garmr backup verify"</code>" or "<code>"garmr backup restore"</code>" on the server."</p>
                    {cold_left_out.then(|| view! {
                        <div class="dimtext">"The archives of older events are not in it. Copy them separately, or set include_cold."</div>
                    })}
                </div>
            }
            .into_any()
        }
    };
    view! { <section class="sect"><h2>"Backups"</h2>{body}</section> }.into_any()
}

/// LLM & AI provider view: the configured provider's state + a REAL test-model
/// probe (airgap-aware). Keys are set in Access; never shown here.
fn llm_tab(store: Store) -> AnyView {
    let status = super::Fetch::new();
    status.load("/api/llm/status".into());
    let result = RwSignal::new(Option::<Value>::None);
    let busy = RwSignal::new(false);
    let do_test = move || {
        busy.set(true);
        leptos::task::spawn_local(async move {
            let r = api::send_post("/admin/llm/test", serde_json::json!({})).await;
            busy.set(false);
            match r {
                Ok(v) => {
                    let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
                    store.log_activity(
                        "LLM test",
                        ok,
                        api::s(&v, if ok { "reply" } else { "error" }),
                        None,
                    );
                    result.set(Some(v));
                }
                Err(e) => {
                    store.log_activity("LLM test failed", false, api::clean(&e.message), None);
                    result.set(Some(serde_json::json!({ "ok": false, "stage": "request", "error": api::clean(&e.message) })));
                }
            }
        });
    };
    view! {
        <div>
            <p class="sub">"The model garmr uses to assess investigations and to answer questions. It is chosen under Configuration, and its key is set under Access."</p>
            {move || {
                let Some(d) = status.data.get() else {
                    if let Some(e) = status.err.get() { return super::error_state(e); }
                    return ui::loading("loading…");
                };
                let yes = |k: &str| d.get(k).and_then(Value::as_bool).unwrap_or(false);
                let external = yes("external");
                let (key_class, key_word) = key_state(external, yes("key_configured"));
                let budget = d.get("daily_budget_usd").and_then(Value::as_f64).unwrap_or(0.0);
                let model = api::s(&d, "model");
                view! {
                    <div class="card">
                        <div class="row">
                            <strong>{if model.is_empty() { "No model is chosen".to_string() } else { model }}</strong>
                            {ui::pill("dim", if external { "outside your network" } else { "on your own network" })}
                            {ui::pill(key_class, key_word)}
                        </div>
                        {yes("blocked_by_airgap").then(|| ui::banner("bad",
                            "garmr is cut off from the internet (air gap), and this model is on it, so it is not used. Choose one on your own network."))}
                        {(budget <= 0.0).then(|| ui::banner("",
                            "It is not in use: its budget is 0. Every investigation goes to a person. To use it, set a daily budget under Configuration."))}
                        {ui::facts([
                            ("Kind", backend(&api::s(&d, "backend")).to_string()),
                            ("First look by", show_val(&d["prefilter_model"])),
                            ("Address", show_val(&d["base_url"])),
                            ("May cost", if budget > 0.0 { format!("${budget:.2} a day") } else { "nothing".into() }),
                            ("Longest answer", format!("{} tokens", show_val(&d["max_tokens"]))),
                        ].into_iter().filter(|(_, v)| v != "—").map(|(k, v)| {
                            (k.to_string(), view! { <span>{v}</span> }.into_any())
                        }).collect())}
                        <div class="row">
                            <button class="btn primary" prop:disabled=move || busy.get() on:click=move |_| do_test()>
                                {move || if busy.get() { "Waiting for an answer…" } else { "Test the model" }}
                            </button>
                            {move || result.get().map(|r| {
                                let ok = r.get("ok").and_then(Value::as_bool).unwrap_or(false);
                                if ok {
                                    let lat = r.get("latency_ms").and_then(Value::as_u64).unwrap_or(0);
                                    view! { <span class="row">{ui::pill("pass", "it works")}<span class="dimtext">{format!("It answered in {lat} ms.")}</span></span> }.into_any()
                                } else {
                                    view! { <span class="row">{ui::pill("bad", "it does not work")}<span>{api::s(&r, "error")}</span></span> }.into_any()
                                }
                            })}
                        </div>
                    </div>
                }.into_any()
            }}
        </div>
    }.into_any()
}

/// The kinds of model garmr can talk to, by the names their makers use.
fn backend(kind: &str) -> &str {
    match kind {
        "Anthropic" | "anthropic" => "Anthropic",
        "OpenAiCompat" | "open_ai_compat" | "openai_compat" => "OpenAI-compatible service",
        "" => "—",
        other => other,
    }
}

/// The key to the model. One on your own network seldom has any, and that is nothing
/// to warn about.
fn key_state(external: bool, key: bool) -> (&'static str, &'static str) {
    match (key, external) {
        (true, _) => ("pass", "key is set"),
        (false, true) => ("bad", "key is missing"),
        (false, false) => ("dim", "no key"),
    }
}

fn audit_tab() -> AnyView {
    let f = super::Fetch::new();
    // The FULL verification report (kind/sequence/detail), so a failed ledger
    // shows WHAT broke — not just a count. Same summary fields as /status.
    f.load("/api/audit/verify".into());
    view! {
        <div>
            <p class="sub">"Everything that somebody decides or changes in garmr is written here, in a chain where each entry seals the one before it. If anybody alters or removes one, it shows."</p>
            {move || {
                if let Some(e) = f.err.get() { return super::error_state(e); }
                match f.data.get() {
                    None => ui::loading("checking every entry…"),
                    Some(v) => {
                        let enabled = v.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                        let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
                        if !enabled {
                            return ui::disabled_panel("The audit ledger", &crate::caps::FeatureState{ state: "disabled".into(), reason: Some("Nobody can see afterwards who decided what. An administrator turns it on in garmr's configuration file on the server.".into())});
                        }
                        let findings = super::arr(&v, "findings");
                        let total = api::num(&v, "findings_total");
                        let truncated = v.get("findings_truncated").and_then(Value::as_bool).unwrap_or(false);
                        let shown = findings.len();
                        let entries = ui::count(api::num(&v, "records"), "entry", "entries");
                        view! {
                            <div class="card">
                                <div class="row">
                                    {if ok { ui::pill("pass", "intact") } else { ui::pill("bad", "damaged") }}
                                    <strong>{if ok {
                                        format!("{entries}, and none has been altered or removed.")
                                    } else {
                                        format!("{entries}, and {} wrong with them.", if total == 1 { "something is".to_string() } else { format!("{total} things are") })
                                    }}</strong>
                                </div>
                                <details class="rawblock">
                                    <summary>"For an auditor"</summary>
                                    {ui::facts([
                                        ("Latest entry", api::num(&v, "head_sequence").to_string()),
                                        ("Checked up to", api::num(&v, "last_sequence").to_string()),
                                        ("Signed checkpoints", api::num(&v, "checkpoints").to_string()),
                                        ("Files", api::num(&v, "segments").to_string()),
                                        ("Signing key", api::s(&v, "key_id")),
                                    ].into_iter().map(|(k, v)| {
                                        (k.to_string(), view! { <span class="mono">{v}</span> }.into_any())
                                    }).collect())}
                                </details>
                            </div>
                            {(!findings.is_empty()).then(move || view! {
                                <section class="sect">
                                    <h2>"Verification findings"</h2>
                                    {truncated.then(|| view! { <p class="dimtext">{format!("showing the first {shown} of {total}")}</p> })}
                                    {super::table(&["kind", "sequence", "detail"],
                                        findings.into_iter().map(|fd| {
                                            let seq = fd.get("sequence").and_then(Value::as_i64)
                                                .map(|s| s.to_string()).unwrap_or_else(|| "—".into());
                                            view! {
                                                <tr>
                                                    <td>{ui::pill("bad", api::s(&fd, "kind"))}</td>
                                                    <td class="mono dimtext">{seq}</td>
                                                    <td class="msg">{api::clean(&api::s(&fd, "detail"))}</td>
                                                </tr>
                                            }
                                        }).collect_view().into_any())}
                                </section>
                            })}
                        }.into_any()
                    }
                }
            }}
        </div>
    }.into_any()
}

fn registry_tab() -> AnyView {
    let active = super::Fetch::new();
    let verify = super::Fetch::new();
    active.load("/api/registry/active".into());
    verify.load("/api/registry/verify".into());
    view! {
        <div>
            <p class="sub">"The models, prompts, tools and detector settings garmr runs on. Every change is a new version, and the old ones are kept."</p>
            {move || verify.data.get().map(|v| {
                let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
                view! {
                    <div class="row">
                        {if ok { ui::pill("pass", "intact") } else { ui::pill("bad", "damaged") }}
                        <span class="dimtext">{format!("{}, put in use {}",
                            ui::count(api::num(&v, "records"), "version", "versions"),
                            ui::count(api::num(&v, "promotions"), "time", "times"))}</span></div>
                }
            })}
            <section class="sect"><h2>"In use"</h2>
                {active.framed("active", "The ones garmr came with.", crate::views::learning::reg_table)}
            </section>
        </div>
    }.into_any()
}

/// Read-only Configuration Center: every curated setting joined to its live
/// effective value + source + reload class, plus classified diagnostics. Secrets
/// are shown as configured/not-set only — never a value. Editing is a later cycle.
fn config_tab(store: Store) -> AnyView {
    let schema = super::Fetch::new();
    let effective = super::Fetch::new();
    let status = super::Fetch::new();
    let revisions = super::Fetch::new();
    schema.load("/api/config/schema".into());
    effective.load("/api/config/effective".into());
    status.load("/api/config/status".into());
    revisions.load("/api/config/revisions".into());
    let offline = super::Fetch::new();
    offline.load("/api/config/offline-ops".into());
    let q = RwSignal::new(String::new());
    let all = RwSignal::new(false);
    // Staged edits: editable key → raw string, present only when it differs from
    // the effective value (so `edits` empty ⇔ nothing pending). The console builds
    // the override from the FULL editable surface (all editable fields at their
    // staged-or-effective value), so an apply never silently reverts a field.
    let edits = RwSignal::new(HashMap::<String, String>::new());
    let report = RwSignal::new(Option::<Value>::None);
    let busy = RwSignal::new(false);
    // The validate → apply contract. A passing validation is bound to a
    // fingerprint of the exact staged values, so editing anything afterwards
    // invalidates it and Apply closes again: what gets applied is always what was
    // actually checked.
    let validation = RwSignal::new(Validation::NotRun);
    let confirm = RwSignal::new(Option::<ConfirmSpec>::None);
    let staged_fp = move || {
        let mut v: Vec<(String, String)> = edits.get().into_iter().collect();
        v.sort();
        confirm_mod::fingerprint(&v)
    };
    let gate = move || confirm_mod::apply_gate(&staged_fp(), edits.get().len(), &validation.get());
    let ts = |sec: i64| {
        if sec > 0 {
            when::ms(sec * 1000, when::Precision::Minute)
        } else {
            "—".into()
        }
    };

    let build = move || -> Option<String> {
        let sc = schema.data.get()?;
        let ef = effective.data.get()?;
        Some(build_override_toml(&sc, &ef, &edits.get()))
    };
    let do_validate = move || {
        let Some(body) = build() else { return };
        busy.set(true);
        validation.set(Validation::Running);
        // Capture the fingerprint of what is being validated, not what is staged
        // when the answer arrives — the operator may edit while it is in flight.
        let fp = staged_fp();
        leptos::task::spawn_local(async move {
            let r = api::send_post(
                "/admin/config/validate",
                serde_json::json!({ "override_toml": body }),
            )
            .await;
            busy.set(false);
            match r {
                Ok(v) => {
                    // `/admin/config/validate` answers with `valid` (plus `changes`,
                    // `warnings`, `restart_required`), not `ok` — confirmed against
                    // the running lab.
                    let valid = v.get("valid").and_then(Value::as_bool).unwrap_or(false);
                    let err = v
                        .get("error")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty());
                    validation.set(match (valid, err) {
                        (_, Some(e)) => Validation::Failed {
                            message: api::clean(e),
                        },
                        (true, None) => Validation::Passed {
                            fingerprint: fp,
                            restart_required: v
                                .get("restart_required")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        },
                        (false, None) => Validation::Failed {
                            message: "the server rejected these values without a reason".into(),
                        },
                    });
                    report.set(Some(v));
                }
                Err(e) => {
                    let msg = api::clean(&e.message);
                    validation.set(Validation::Failed {
                        message: msg.clone(),
                    });
                    report.set(Some(serde_json::json!({ "error": msg })));
                }
            }
        });
    };
    let do_apply = move || {
        let Some(body) = build() else { return };
        busy.set(true);
        leptos::task::spawn_local(async move {
            let r = api::send_post(
                "/admin/config/apply",
                serde_json::json!({ "override_toml": body, "note": "applied from console" }),
            )
            .await;
            busy.set(false);
            match r {
                Ok(v) => {
                    store.log_activity(
                        "Configuration saved",
                        true,
                        "garmr reads it at its next restart",
                        None,
                    );
                    report.set(Some(v));
                    edits.set(HashMap::new());
                    effective.load("/api/config/effective".into());
                    revisions.load("/api/config/revisions".into());
                    status.load("/api/config/status".into());
                }
                Err(e) => {
                    store.log_activity(
                        "Saving the configuration was refused",
                        false,
                        api::clean(&e.message),
                        None,
                    );
                    report.set(Some(serde_json::json!({ "error": api::clean(&e.message) })));
                }
            }
        });
    };
    // The revision a confirmed rollback will restore.
    let pending_rollback = RwSignal::new(Option::<u64>::None);
    let confirm_rollback = RwSignal::new(Option::<ConfirmSpec>::None);
    let do_rollback = move |seq: u64| {
        leptos::task::spawn_local(async move {
            match api::send_post("/admin/config/rollback", serde_json::json!({ "seq": seq })).await
            {
                Ok(_) => {
                    store.log_activity(
                        "Went back to an earlier configuration",
                        true,
                        format!("version {seq}"),
                        None,
                    );
                    effective.load("/api/config/effective".into());
                    revisions.load("/api/config/revisions".into());
                    status.load("/api/config/status".into());
                }
                Err(e) => store.log_activity(
                    "Going back was refused",
                    false,
                    api::clean(&e.message),
                    None,
                ),
            }
        });
    };

    view! {
        <div>
            <p class="sub">"Change a setting, check it and save it. garmr reads it when it restarts."</p>

            {move || status.data.get()
                .and_then(|s| s.get("restart_pending").and_then(Value::as_bool))
                .filter(|p| *p)
                .map(|_| view! {
                    <section class="sect"><div class="row">
                        {ui::pill("warn", "restart pending")}
                        <span>"There are saved changes that garmr has not read yet. Run "
                            <code class="mono">"systemctl restart garmr"</code>" on the server."</span>
                    </div></section>
                })}

            {move || {
                let n = edits.get().len();
                if n == 0 { return ().into_any(); }
                view! {
                    <section class="sect"><div class="row">
                        {ui::pill("warn", format!("{}, not saved", ui::count(n as i64, "change", "changes")))}
                        <button class="btn" prop:disabled=move || busy.get() on:click=move |_| do_validate()>"Check changes"</button>
                        <button class="btn primary" prop:disabled=move || busy.get() || !gate().can_apply()
                            on:click=move |_| {
                                let restart = matches!(gate(), ApplyGate::Ready { restart_required: true });
                                let n = edits.get().len();
                                let keys = { let mut k: Vec<String> = edits.get().keys().cloned().collect(); k.sort(); k.join(", ") };
                                let mut spec = ConfirmSpec::new(
                                    "Save the changes",
                                    format!("{}: {keys}", ui::count(n as i64, "setting", "settings")),
                                    "The new values are saved as a new version of the configuration.",
                                    Reversibility::ForwardOnly(
                                        "you can go back to an earlier version at any time".into()),
                                    "Save changes",
                                );
                                if restart { spec = spec.needs_restart(); }
                                confirm.set(Some(spec));
                            }>"Save changes"</button>
                        <button class="btn ghost" on:click=move |_| {
                            edits.set(HashMap::new()); report.set(None); validation.set(Validation::NotRun);
                        }>"Undo changes"</button>
                        {move || busy.get().then(|| view! { <span class="dimtext">"working…"</span> })}
                    </div>
                    // Why Apply is unavailable — never a silently dead control.
                    {move || {
                        let g = gate();
                        (!g.can_apply()).then(|| view! {
                            <div class="banner dim" role="status">{g.reason()}</div>
                        })
                    }}
                    </section>
                }.into_any()
            }}

            <ui::ConfirmDialog spec=confirm on_confirm=move || do_apply()/>
            <ui::ConfirmDialog spec=confirm_rollback on_confirm=move || {
                if let Some(seq) = pending_rollback.get() { do_rollback(seq); }
            }/>

            {move || report.get().map(|r| {
                let err = r.get("error").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                let applied = r.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let restart = r.get("restart_required").and_then(Value::as_bool).unwrap_or(false);
                let revseq = r.get("revision").and_then(|v| v.get("seq")).and_then(Value::as_u64).unwrap_or(0);
                let changes = super::arr(&r, "changes");
                let warnings = super::arr(&r, "warnings");
                let nchg = changes.len();
                view! {
                    <section class="sect"><h2>{if applied { "Saved" } else { "The check" }}</h2>
                        {err.map(|e| view! { <div class="row">{ui::pill("bad", "refused")}<span class="dimtext">{e}</span></div> })}
                        {applied.then(|| view! { <div class="row">{ui::pill("pass", "saved")}<span class="dimtext">{format!("as version {revseq}")}</span></div> })}
                        {restart.then(|| view! { <div class="row">{ui::pill("dim", "needs a restart")}<span class="dimtext">"garmr reads it the next time it starts."</span></div> })}
                        {(!changes.is_empty()).then(move || view! {
                            <div>
                                <div class="dimtext">{format!("{}:", ui::count(nchg as i64, "change", "changes"))}</div>
                                {super::table(&["setting", "from", "to", "in force"], changes.into_iter().map(|c| {
                                    let old = c.get("old").cloned().unwrap_or(Value::Null);
                                    let new = c.get("new").cloned().unwrap_or(Value::Null);
                                    view! { <tr><td class="mono">{api::s(&c, "key")}</td><td class="mono">{show_val(&old)}</td><td class="mono">{show_val(&new)}</td><td>{takes_effect(&api::s(&c, "reload"))}</td></tr> }
                                }).collect_view().into_any())}
                            </div>
                        })}
                        {warnings.into_iter().map(|w| view! { <div class="row">{ui::pill("warn", "note")}<span class="dimtext">{w.as_str().unwrap_or("").to_string()}</span></div> }).collect_view()}
                    </section>
                }
            })}
            {move || status.data.get().map(|s| {
                let diags = super::arr(&s, "diagnostics");
                if diags.is_empty() {
                    return ().into_any();
                }
                view! {
                    <section class="sect"><h2>"Worth looking at"</h2>
                        {diags.into_iter().map(|d| {
                            let sev = api::s(&d, "severity");
                            let cls = match sev.as_str() {
                                "security_critical" => "bad",
                                "operational" | "degraded" => "warn",
                                _ => "dim",
                            };
                            view! {
                                <div class="row">
                                    {ui::pill(cls, crate::status::humanize(&sev))}
                                    <strong>{api::s(&d, "title")}</strong>
                                    <span class="dimtext">{api::clean(&api::s(&d, "detail"))}</span>
                                </div>
                            }
                        }).collect_view()}
                    </section>
                }.into_any()
            })}
            <div class="searchbar">
                <input type="search" class="grow" placeholder="Search the settings"
                    // A placeholder is not a label: it vanishes on the first
                    // keystroke and is not reliably announced.
                    aria-label="Search the settings"
                    prop:value=move || q.get() on:input=move |ev| q.set(event_target_value(&ev))/>
                <span class="chk-help">
                    <label class="chk"><input type="checkbox" prop:checked=move || all.get()
                        on:change=move |ev| all.set(event_target_checked(&ev))/>" Also what is set on the server"</label>
                    {ui::help_tip("Most settings are kept in garmr's files on the server, because a change to them could lock you out or open garmr to others. They can be read here. A search finds them too.")}
                </span>
            </div>
            {move || {
                let (Some(sc), Some(ef)) = (schema.data.get(), effective.data.get()) else {
                    if let Some(e) = schema.err.get().or_else(|| effective.err.get()) {
                        return super::error_state(e);
                    }
                    return ui::loading("loading configuration…");
                };
                let sections = super::arr(&sc, "sections");
                let sfields = super::arr(&sc, "fields");
                let mut eff_by_key: HashMap<String, Value> = HashMap::new();
                for e in super::arr(&ef, "fields") {
                    eff_by_key.insert(api::s(&e, "key"), e);
                }
                let needle = q.get().to_lowercase();
                let everything = all.get() || !needle.is_empty();
                let out = sections.into_iter().map(|secv| {
                    let sec = secv.as_str().unwrap_or("").to_string();
                    let rows: Vec<AnyView> = sfields.iter()
                        .filter(|f| api::s(f, "section") == sec)
                        .filter(|f| {
                            let hay = format!("{} {} {}", api::s(f, "key"), api::s(f, "label"), api::s(f, "description")).to_lowercase();
                            let editable = f.get("editable").and_then(Value::as_bool).unwrap_or(false);
                            (everything || editable) && (needle.is_empty() || hay.contains(&needle))
                        })
                        .map(|f| config_field_row(f, eff_by_key.get(&api::s(f, "key")), edits))
                        .collect();
                    (sec, rows)
                }).filter(|(_, rows)| !rows.is_empty()).map(|(sec, rows)| {
                    view! {
                        <section class="sect settings"><h2>{crate::status::humanize(&sec)}</h2>
                            {super::table(&["setting", "value"], rows.into_iter().collect_view().into_any())}
                        </section>
                    }.into_any()
                }).collect::<Vec<_>>();
                if out.is_empty() {
                    return ui::empty("No setting matches.");
                }
                view! { <div>{out.into_iter().collect_view()}</div> }.into_any()
            }}

            {move || {
                let mut revs = revisions.rows("revisions");
                if revs.is_empty() { return ().into_any(); }
                revs.reverse(); // newest first
                view! {
                    <section class="sect"><h2>"Earlier versions"</h2>
                        {super::table(&["version", "saved", "by", "note", "", ""], revs.into_iter().map(|r| {
                            let seq = r.get("seq").and_then(Value::as_u64).unwrap_or(0);
                            let is_cur = r.get("is_current").and_then(Value::as_bool).unwrap_or(false);
                            let saved = ts(r.get("ts").and_then(Value::as_i64).unwrap_or(0));
                            view! { <tr>
                                <td class="mono">{seq.to_string()}</td>
                                <td class="time">{saved}</td>
                                <td class="dimtext">{api::s(&r, "author")}</td>
                                <td class="dimtext">{api::clean(&api::s(&r, "note"))}</td>
                                <td>{is_cur.then(|| ui::pill("pass", "in use"))}</td>
                                <td>{(!is_cur).then(move || view! { <button class="btn ghost" on:click=move |_| {
                                    pending_rollback.set(Some(seq));
                                    confirm_rollback.set(Some(ConfirmSpec::new(
                                        "Go back to this version",
                                        format!("version {seq}"),
                                        "The values from that version are saved again, as the newest.",
                                        Reversibility::ForwardOnly(
                                            "every version is kept, and you can go back to any of them".into()),
                                        "Go back",
                                    ).needs_restart()));
                                }>"Go back to it"</button> })}</td>
                            </tr> }
                        }).collect_view().into_any())}
                    </section>
                }.into_any()
            }}

            {move || {
                let Some(d) = offline.data.get() else { return ().into_any(); };
                let ops = super::arr(&d, "operations");
                if ops.is_empty() { return ().into_any(); }
                view! {
                    <details class="known sect"><summary>"What is done on the server"</summary>
                        <p class="dimtext">"garmr has to be stopped for these, so they cannot be done from here."</p>
                        {ops.into_iter().map(|o| {
                            let prereqs = super::arr(&o, "prerequisites").into_iter()
                                .filter_map(|p| p.as_str().map(str::to_string)).collect::<Vec<_>>().join("; ");
                            view! {
                                <div class="card">
                                    <div class="row"><strong>{api::s(&o, "title")}</strong></div>
                                    <div class="dimtext">{api::s(&o, "why_offline")}</div>
                                    <div><code class="mono">{api::s(&o, "command")}</code></div>
                                    <div class="dimtext">{format!("Before you start: {prereqs}")}</div>
                                </div>
                            }
                        }).collect_view()}
                    </details>
                }.into_any()
            }}
        </div>
    }.into_any()
}

/// When a changed setting is used, in words.
fn takes_effect(reload: &str) -> &'static str {
    match reload {
        "hot" => "at once",
        "restart" => "after a restart",
        "governed" => "with a new version",
        _ => "—",
    }
}

/// Stringify a JSON config value for display (bools as yes/no, lists joined,
/// null as an em-dash).
fn show_val(v: &Value) -> String {
    match v {
        Value::Null => "—".into(),
        Value::Bool(b) => {
            if *b {
                "yes".into()
            } else {
                "no".into()
            }
        }
        Value::String(s) if s.is_empty() => "—".into(),
        Value::String(s) => s.clone(),
        Value::Array(a) if a.is_empty() => "[]".into(),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| x.to_string())
            })
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

/// The raw string an editor input shows for an effective JSON value.
fn effective_raw(v: &Value) -> String {
    match v {
        Value::Bool(b) => {
            if *b {
                "true".into()
            } else {
                "false".into()
            }
        }
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Format a raw editor string as a TOML scalar of the field's kind (so a float
/// field gets a decimal, a string is quoted+escaped, a bool is true/false).
fn toml_scalar(kind: &str, raw: &str) -> String {
    let raw = raw.trim();
    match kind {
        "bool" => {
            if matches!(raw, "true" | "yes" | "1" | "on") {
                "true".into()
            } else {
                "false".into()
            }
        }
        "int" => {
            if raw.is_empty() {
                "0".into()
            } else {
                raw.to_string()
            }
        }
        "float" => {
            if raw.is_empty() {
                "0.0".into()
            } else if raw.contains(['.', 'e', 'E']) {
                raw.to_string()
            } else {
                format!("{raw}.0") // a plain integer for a float field must carry a decimal
            }
        }
        _ => format!("\"{}\"", raw.replace('\\', "\\\\").replace('"', "\\\"")),
    }
}

/// Build the full-editable-surface override TOML: every `editable` field at its
/// staged value (or its current effective value if untouched), grouped by section.
/// Including all editable fields — not just the changed ones — means an apply can
/// never silently revert a previously-persisted editable field.
fn build_override_toml(sc: &Value, ef: &Value, edits: &HashMap<String, String>) -> String {
    let mut eff_by_key: HashMap<String, Value> = HashMap::new();
    for e in super::arr(ef, "fields") {
        eff_by_key.insert(api::s(&e, "key"), e);
    }
    let mut by_section: std::collections::BTreeMap<String, Vec<(String, String)>> =
        std::collections::BTreeMap::new();
    for f in super::arr(sc, "fields") {
        if !f.get("editable").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let key = api::s(&f, "key");
        let kind = api::s(&f, "kind");
        let Some((section, field)) = key.split_once('.') else {
            continue;
        };
        let raw = edits.get(&key).cloned().unwrap_or_else(|| {
            eff_by_key
                .get(&key)
                .and_then(|e| e.get("value"))
                .map(effective_raw)
                .unwrap_or_default()
        });
        by_section
            .entry(section.to_string())
            .or_default()
            .push((field.to_string(), toml_scalar(&kind, &raw)));
    }
    let mut out = String::new();
    for (sec, fields) in by_section {
        out.push_str(&format!("[{sec}]\n"));
        for (field, val) in fields {
            out.push_str(&format!("{field} = {val}\n"));
        }
    }
    out
}

/// A note from the server, with its full stop.
fn sentence(note: &str) -> String {
    let note = note.trim();
    if note.ends_with('.') {
        note.into()
    } else {
        format!("{note}.")
    }
}

/// One settings row: label + description; the value cell is a staged input for an
/// `editable` field (else read-only); source / reload-class badges; and notes.
fn config_field_row(
    f: &Value,
    eff: Option<&Value>,
    edits: RwSignal<HashMap<String, String>>,
) -> AnyView {
    let label = api::s(f, "label");
    let key = api::s(f, "key");
    let desc = api::s(f, "description");
    let secret = f.get("secret").and_then(Value::as_bool).unwrap_or(false);
    let editable = f.get("editable").and_then(Value::as_bool).unwrap_or(false);
    let kind = api::s(f, "kind");
    let reload = api::s(f, "reload");
    let restart = api::s(f, "restart_impact");
    let airgap = api::s(f, "airgap_impact");
    let source = eff.map(|e| api::s(e, "source")).unwrap_or_default();
    let overridden = eff
        .and_then(|e| e.get("overridden_by_env"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let eff_value = eff
        .and_then(|e| e.get("value"))
        .cloned()
        .unwrap_or(Value::Null);
    let eff_raw = effective_raw(&eff_value);

    let value_cell = if secret {
        let configured = eff
            .and_then(|e| e.get("configured"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if configured {
            ui::pill("pass", "set")
        } else {
            ui::pill("dim", "not set")
        }
    } else if editable {
        if kind == "bool" {
            let (k1, k2) = (key.clone(), key.clone());
            let (e1, e2) = (eff_raw.clone(), eff_raw.clone());
            view! {
                <input type="checkbox"
                    // The visible label sits in a separate table cell, so the
                    // control needs its own accessible name — every one of these
                    // was previously unlabelled.
                    aria-label=format!("{label} ({key})")
                    prop:checked=move || edits.get().get(&k2).cloned().unwrap_or_else(|| e2.clone()) == "true"
                    on:change=move |ev| {
                        let v = if event_target_checked(&ev) { "true" } else { "false" }.to_string();
                        let mut m = edits.get();
                        if v == e1 { m.remove(&k1); } else { m.insert(k1.clone(), v); }
                        edits.set(m);
                    }/>
            }.into_any()
        } else {
            let (k1, k2) = (key.clone(), key.clone());
            let (e1, e2) = (eff_raw.clone(), eff_raw.clone());
            view! {
                <input type="text" class="mono grow"
                    aria-label=format!("{label} ({key})")
                    aria-describedby=format!("cfgdesc-{key}")
                    prop:value=move || edits.get().get(&k2).cloned().unwrap_or_else(|| e2.clone())
                    on:input=move |ev| {
                        let v = event_target_value(&ev);
                        let mut m = edits.get();
                        if v == e1 { m.remove(&k1); } else { m.insert(k1.clone(), v); }
                        edits.set(m);
                    }/>
            }
            .into_any()
        }
    } else {
        view! { <span class="mono">{show_val(&eff_value)}</span> }.into_any()
    };
    let notes = {
        let mut parts: Vec<String> = Vec::new();
        if overridden || source == "env" {
            parts.push("Set in garmr's environment, which wins over what is saved here.".into());
        }
        // That a restart is needed is said once, above all of them.
        if reload == "hot" {
            parts.push("A change is used at once.".into());
        }
        if !restart.is_empty() {
            parts.push(format!("At a restart: {}", sentence(&restart)));
        }
        if !airgap.is_empty() {
            parts.push(format!("Air gap: {}", sentence(&airgap)));
        }
        parts.join(" ")
    };
    view! {
        <tr>
            <td>
                <div><strong>{label.clone()}</strong></div>
                <div class="dimtext mono">{key.clone()}</div>
                // Referenced by the input's aria-describedby, so the setting's
                // explanation is announced with the control rather than orphaned.
                <div class="dimtext" id=format!("cfgdesc-{key}")>{desc}</div>
                {(!notes.is_empty()).then(|| view! { <div class="dimtext">{notes}</div> })}
            </td>
            <td class="cfg-value">{value_cell}</td>
        </tr>
    }
    .into_any()
}

/// A lamp and what it says.
type Say = (&'static str, &'static str);

/// What `/api/security/posture` answers, in words: (field, when it is so, when not).
/// A choice that is as good as its opposite, such as being connected, has no lamp.
const POSTURE: [(&str, Say, Say); 7] = [
    (
        "auth_enabled",
        ("pass", "People have to log in."),
        ("warn", "Nobody has to log in: whoever reaches this address can read everything. Set GARMR_ADMIN_TOKEN or GARMR_WEBAUTHN_RP_ID on the server."),
    ),
    (
        "passkey_enabled",
        ("pass", "They log in with a passkey, which cannot be guessed or tricked out of them."),
        ("", "Passkeys are off. Set GARMR_WEBAUTHN_RP_ID on the server to use them."),
    ),
    (
        "audit_ledger_enabled",
        ("pass", "Every decision and change is written to the audit ledger."),
        ("warn", "The audit ledger is off, so nobody can see afterwards who decided what."),
    ),
    (
        "csrf_guard",
        ("pass", "Another website cannot do anything here through your browser."),
        ("warn", "Another website could do things here through your browser."),
    ),
    (
        "security_headers",
        ("pass", "The browser is told to run nothing but garmr's own code."),
        ("warn", "The browser is not told to run only garmr's own code."),
    ),
    (
        "airgap",
        ("pass", "garmr is cut off from the internet (air gap)."),
        ("", "garmr may use the internet, for what it has been set up to reach."),
    ),
    (
        "read_only",
        ("", "This server is a read-only copy of another one."),
        ("", "This is the server that takes in events and where changes are made."),
    ),
];

fn posture_tab() -> AnyView {
    let posture = super::Fetch::new();
    posture.load("/api/security/posture".into());
    view! {
        <div>
            <p class="sub">"How this garmr is protected."</p>
            {move || {
                if let Some(e) = posture.err.get() { return super::error_state(e); }
                let Some(p) = posture.data.get() else { return ui::loading("loading…"); };
                view! {
                    <ul class="checks">{POSTURE.iter().map(|(key, yes, no)| {
                        let on = p.get(*key).and_then(Value::as_bool).unwrap_or(false);
                        let (class, words) = if on { *yes } else { *no };
                        view! {
                            <li>
                                <span class=format!("lamp {class}") aria-hidden="true"></span>
                                <div>{words}{(class == "warn").then(|| view! { <span class="vh">" (needs attention)"</span> })}</div>
                            </li>
                        }
                    }).collect_view()}</ul>
                }.into_any()
            }}
        </div>
    }.into_any()
}

/// Operator access: hold an admin token this session so protected controls
/// resolve to an Admin principal (mirrors a CLI/machine caller; a passkey session
/// supersedes it in production). Never persisted to disk.
fn access_tab(store: Store) -> AnyView {
    let passkeys = move || store.caps.get().is_some_and(|c| c.passkey_enabled());
    // Whoever logs in through an identity provider has a session too.
    let sessions = move || {
        store
            .caps
            .get()
            .is_some_and(|c| c.passkey_enabled() || c.oidc_enabled())
    };
    let tok = RwSignal::new(String::new());
    let set = move || {
        let t = tok.get_untracked();
        api::set_operator_token(Some(t.clone()));
        store.operator.set(api::has_operator_token());
        // Session-scoped only (cleared when the tab closes), never localStorage.
        if let Some(s) = web_sys::window()
            .and_then(|w| w.session_storage().ok())
            .flatten()
        {
            let _ = s.set_item("garmr-operator", &t);
        }
        tok.set(String::new());
        store.log_activity("Admin token in use", true, "until you close this tab", None);
    };
    let clear = move || {
        api::set_operator_token(None);
        store.operator.set(false);
        if let Some(s) = web_sys::window()
            .and_then(|w| w.session_storage().ok())
            .flatten()
        {
            let _ = s.remove_item("garmr-operator");
        }
        store.log_activity("Admin token no longer in use", true, String::new(), None);
    };
    view! {
        <div>
            // Without passkeys a token is the only way to be anybody here, so it comes
            // first. With them it is the way in when a passkey is no help.
            {move || (!passkeys()).then(|| token_card(store, tok, set, clear))}
            // An invitation is a link to register a passkey, so the two go together.
            {move || passkeys().then(|| view! { {passkeys_section(store)}{invitations_section(store)} })}
            {move || sessions().then(|| sessions_section(store))}
            {api_credentials_section(store)}
            {secrets_section(store)}
            {move || passkeys().then(|| token_card(store, tok, set, clear))}
        </div>
    }
    .into_any()
}

/// Act as an administrator with a token, for as long as the tab is open.
fn token_card(
    store: Store,
    tok: RwSignal<String>,
    set: impl Fn() + Copy + Send + Sync + 'static,
    clear: impl Fn() + Copy + Send + Sync + 'static,
) -> AnyView {
    view! {
        <section class="sect">
            <h2>"Admin token"</h2>
            <p class="dimtext">"For when you cannot log in with a passkey. The token is kept in this tab only, until you close it."</p>
            <div class="card">
                {move || if store.operator.get() {
                    view! {
                        <div class="row">
                            {ui::pill("pass", "in use")}
                            <span>"You act as an administrator in this tab."</span>
                            <button class="btn" on:click=move |_| clear()>"Stop using it"</button>
                        </div>
                    }.into_any()
                } else {
                    view! {
                        <div class="row">
                            <input type="password" class="grow" aria-label="Admin token" placeholder="Paste the token"
                                autocomplete="off"
                                prop:value=move || tok.get()
                                on:input=move |ev| tok.set(event_target_value(&ev))/>
                            <button class="btn primary" prop:disabled=move || tok.get().trim().is_empty()
                                on:click=move |_| set()>"Use it"</button>
                        </div>
                    }.into_any()
                }}
            </div>
        </section>
    }
    .into_any()
}

/// Scoped machine API credentials: issue (token shown once), list, revoke. Issue
/// and revoke require step-up server-side.
fn api_credentials_section(store: Store) -> AnyView {
    let creds = super::Fetch::new();
    creds.load("/api/credentials".into());
    let name = RwSignal::new(String::new());
    // Least-privilege default. Bound to the <option> `selected` attributes below so
    // the rendered selection always matches what `issue()` submits (a bare `prop:value`
    // on <select> can fail to paint the initial selection, minting a higher role than shown).
    let role = RwSignal::new("viewer".to_string());
    let scopes = RwSignal::new(String::new());
    let issued = RwSignal::new(Option::<String>::None);
    let issue = move || {
        let n = name.get_untracked();
        if n.trim().is_empty() {
            return;
        }
        let sc: Vec<String> = scopes
            .get_untracked()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let body = serde_json::json!({"name": n, "role": role.get_untracked(), "scopes": sc});
        leptos::task::spawn_local(async move {
            match api::send_post("/admin/credentials", body).await {
                Ok(v) => {
                    issued.set(v.get("token").and_then(Value::as_str).map(str::to_string));
                    store.log_activity("Token created", true, "copy it now", None);
                    creds.load("/api/credentials".into());
                }
                Err(e) => store.log_activity(
                    "Creating the token was refused",
                    false,
                    api::clean(&e.message),
                    None,
                ),
            }
        });
        name.set(String::new());
    };
    // The target of a pending confirmed revoke. Held separately from the spec so
    // the dialog's callback (which must be Copy) can read which row was chosen.
    let pending_revoke = RwSignal::new(Option::<(String, String)>::None);
    let confirm = RwSignal::new(Option::<ConfirmSpec>::None);
    let revoke = move |id: String, label: String| {
        leptos::task::spawn_local(async move {
            match api::send_post("/admin/credentials/revoke", serde_json::json!({"id": id})).await {
                Ok(_) => {
                    store.log_activity("Token revoked", true, label, None);
                    creds.load("/api/credentials".into());
                }
                Err(e) => store.log_activity(
                    "Revoking the token was refused",
                    false,
                    api::clean(&e.message),
                    None,
                ),
            }
        });
    };
    view! {
        <section class="sect">
            <h2>"Tokens for programs"</h2>
            <p class="dimtext">"One for each program that sends events or reads from garmr. A token is shown once, when it is made. If you logged in a while ago, garmr asks you to log in again first."</p>
            <div class="form-grid">
                <label>"Name"
                    <input type="text" placeholder="for example pgaudit-shipper" prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                </label>
                <label>"Role"
                    <select on:change=move |ev| role.set(event_target_value(&ev))>
                        <option value="viewer" selected=move || role.get() == "viewer">"viewer"</option>
                        <option value="analyst" selected=move || role.get() == "analyst">"analyst"</option>
                        <option value="admin" selected=move || role.get() == "admin">"admin"</option>
                    </select>
                </label>
                <label class="wide">
                    <span class="field-head">"Only for (optional)"{ui::help_tip("What the token may be used for, separated by commas, such as the sources it may send. Leave it empty to allow everything the role does.")}</span>
                    <input type="text" aria-label="Only for, separated by commas" prop:value=move || scopes.get() on:input=move |ev| scopes.set(event_target_value(&ev))/>
                </label>
                <button class="btn primary" on:click=move |_| issue()>"Create token"</button>
            </div>
            {move || issued.get().map(|t| view! {
                <div class="card">
                    <div class="dimtext">"Copy the token now. It is not shown again."</div>
                    <input type="text" class="wide mono" aria-label="The new token" prop:value=t readonly=true/>
                    <button class="btn ghost" on:click=move |_| issued.set(None)>"I have copied it"</button>
                </div>
            })}
            {move || {
                if let Some(e) = creds.err.get() { return super::error_state(e); }
                let rows = creds.rows("credentials");
                let legacy = creds.data.get().map(|d| super::arr(&d, "legacy")).unwrap_or_default();
                if rows.is_empty() && legacy.is_empty() { return ui::empty("No tokens yet."); }
                let body = rows.into_iter().map(|c| {
                    let id = api::s(&c, "id");
                    let label = api::s(&c, "name");
                    let status = api::s(&c, "status");
                    let active = status == "active";
                    let id2 = id.clone(); let l2 = label.clone();
                    view! {
                        <tr>
                            <td>{api::s(&c, "name")}</td>
                            <td class="mono">{api::s(&c, "principal")}</td>
                            <td>{ui::pill("dim", api::s(&c, "role"))}</td>
                            <td class="dimtext">{super::arr(&c, "scopes").into_iter().filter_map(|s| s.as_str().map(str::to_string)).collect::<Vec<_>>().join(", ")}</td>
                            <td>{if active { ui::pill("pass", "active") } else { ui::pill("warn", status) }}</td>
                            <td>{active.then(move || view! { <button class="btn ghost" on:click=move |_| {
                                pending_revoke.set(Some((id2.clone(), l2.clone())));
                                confirm.set(Some(ConfirmSpec::new(
                                    "Revoke this token",
                                    l2.clone(),
                                    "The token stops working at once, and so does whatever still uses it.",
                                    Reversibility::Irreversible,
                                    "Revoke token",
                                ).danger()));
                            }>"Revoke"</button> })}</td>
                        </tr>
                    }
                }).collect_view();
                let legacy_body = legacy.into_iter().map(|l| view! {
                    <tr>
                        <td>{format!("{}, from the server", api::s(&l, "principal"))}</td>
                        <td class="mono">{api::s(&l, "principal")}</td>
                        <td>{ui::pill("dim", api::s(&l, "role"))}</td>
                        <td class="dimtext" colspan="3">"Set in garmr's environment file. Change it there."</td>
                    </tr>
                }).collect_view();
                super::table(&["name", "acts as", "role", "only for", "status", ""],
                    view! { {body}{legacy_body} }.into_any())
            }}
            <ui::ConfirmDialog spec=confirm on_confirm=move || {
                if let Some((id, label)) = pending_revoke.get() { revoke(id, label); }
            }/>
        </section>
    }.into_any()
}

/// Write-only secret management: per-secret source + fingerprint (never a value),
/// set/replace for the sealed-store-writable ones, and an airgap-aware LLM key
/// test. Setting requires step-up server-side.
fn secrets_section(store: Store) -> AnyView {
    let secrets = super::Fetch::new();
    secrets.load("/api/secrets".into());
    view! {
        <section class="sect">
            <h2>"Secrets"</h2>
            <p class="dimtext">"Keys and passwords garmr uses to reach other systems. You can replace one here but never read it. garmr uses the new one after a restart."</p>
            {move || {
                if let Some(e) = secrets.err.get() { return super::error_state(e); }
                let Some(data) = secrets.data.get() else { return ui::loading("loading…"); };
                let writable_store = data.get("writable_store").and_then(Value::as_bool).unwrap_or(false);
                let rows = super::arr(&data, "secrets");
                view! {
                    <div>
                        {(!writable_store).then(|| view! {
                            <div class="banner warn">"Secrets cannot be set from here, because the server has no master key to encrypt them with. They come from garmr's environment file."</div>
                        })}
                        {super::table(&["secret", "set in", "fingerprint", "new value", ""],
                            rows.into_iter().map(|s| secret_row(store, s, secrets)).collect_view().into_any())}
                    </div>
                }.into_any()
            }}
        </section>
    }.into_any()
}

fn secret_row(store: Store, s: Value, secrets: super::Fetch) -> AnyView {
    let name = api::s(&s, "name");
    let source = api::s(&s, "source");
    let fp = api::s(&s, "fingerprint");
    let writable = s.get("writable").and_then(Value::as_bool).unwrap_or(false);
    let overridden = s
        .get("overridden_by_env")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_llm = name == "ANTHROPIC_API_KEY" || name == "GARMR_OPENAI_API_KEY";
    let val = RwSignal::new(String::new());
    let set_name = name.clone();
    let set = move || {
        let name = set_name.clone();
        let v = val.get_untracked();
        if v.is_empty() {
            return;
        }
        leptos::task::spawn_local(async move {
            match api::send_post(
                "/admin/secrets",
                serde_json::json!({"name": name, "value": v}),
            )
            .await
            {
                Ok(_) => {
                    store.log_activity("Secret saved", true, "garmr uses it after a restart", None);
                    secrets.load("/api/secrets".into());
                }
                Err(e) => store.log_activity(
                    "Saving the secret was refused",
                    false,
                    api::clean(&e.message),
                    None,
                ),
            }
        });
        val.set(String::new());
    };
    let test_name = name.clone();
    let label = format!("New value for {name}");
    let test = move || {
        let name = test_name.clone();
        leptos::task::spawn_local(async move {
            match api::send_post("/admin/secrets/test", serde_json::json!({"name": name})).await {
                Ok(v) => store.log_activity(
                    "Secret test",
                    v.get("ok").and_then(Value::as_bool).unwrap_or(false),
                    api::clean(&api::s(&v, "note")),
                    None,
                ),
                Err(e) => {
                    store.log_activity("Secret test failed", false, api::clean(&e.message), None)
                }
            }
        });
    };
    let src_badge = match source.as_str() {
        "env" => ui::pill("pass", "the environment"),
        "sealed" => ui::pill("pass", "garmr, encrypted"),
        _ => ui::pill("dim", "not set"),
    };
    view! {
        <tr>
            <td class="mono">{name}</td>
            <td>{src_badge}{overridden.then(|| ui::pill("dim", "the environment wins"))}</td>
            <td class="mono dimtext">{if fp.is_empty() { "—".to_string() } else { fp }}</td>
            <td>
                {if writable {
                    view! { <input type="password" aria-label=label placeholder="New value" prop:value=move || val.get()
                        on:input=move |ev| val.set(event_target_value(&ev))/> }.into_any()
                } else {
                    view! { <span class="dimtext">"—"</span> }.into_any()
                }}
            </td>
            <td>
                {writable.then(move || view! { <button class="btn ghost" on:click=move |_| set()>"Save"</button> })}
                {is_llm.then(move || view! { <button class="btn ghost" on:click=move |_| test()>"Test"</button> })}
            </td>
        </tr>
    }.into_any()
}

/// Passkey credential administration: the registered authenticators, the named
/// identity + role each logs in as, and revoke (step-up + last-admin protected).
/// Registration itself is the WebAuthn ceremony on the /login page (needs
/// navigator.credentials.create).
fn passkeys_section(store: Store) -> AnyView {
    let creds = super::Fetch::new();
    creds.load("/auth/passkey/credentials".into());
    let ts = |sec: i64| {
        if sec > 0 {
            when::ms(sec * 1000, when::Precision::Minute)
        } else {
            "—".into()
        }
    };
    let pending_passkey = RwSignal::new(Option::<(String, String)>::None);
    let confirm_passkey = RwSignal::new(Option::<ConfirmSpec>::None);
    let revoke = move |id: String, label: String| {
        leptos::task::spawn_local(async move {
            match api::send_post(
                "/auth/passkey/credentials/revoke",
                serde_json::json!({"id": id}),
            )
            .await
            {
                Ok(_) => {
                    store.log_activity("Passkey revoked", true, label, None);
                    creds.load("/auth/passkey/credentials".into());
                }
                Err(e) => store.log_activity(
                    "Passkey revoke refused",
                    false,
                    api::clean(&e.message),
                    None,
                ),
            }
        });
    };
    view! {
        <section class="sect">
            <h2>"Passkeys"</h2>
            <p class="dimtext">"Who can log in, and with which key. The last key of an administrator cannot be revoked."</p>
            {move || {
                if let Some(e) = creds.err.get() { return super::error_state(e); }
                let rows = creds.rows("credentials");
                if rows.is_empty() { return ui::empty("No passkeys yet. Register one on the login page."); }
                super::table(&["user", "role", "key", "registered", "last used", ""],
                    rows.into_iter().map(|c| {
                        let id = api::s(&c, "id");
                        let label = api::s(&c, "label");
                        let disabled = c.get("disabled").and_then(Value::as_bool).unwrap_or(false);
                        let created = api::num(&c, "created");
                        let last = c.get("last_used").and_then(Value::as_i64).unwrap_or(0);
                        let id2 = id.clone();
                        let label2 = label.clone();
                        view! {
                            <tr>
                                <td class="mono">{api::s(&c, "user")}</td>
                                <td>{ui::pill("dim", api::s(&c, "role"))}</td>
                                <td>{label}{disabled.then(|| ui::pill("warn", "disabled"))}</td>
                                <td class="time">{ts(created)}</td>
                                <td class="time">{ts(last)}</td>
                                <td><button class="btn ghost" on:click=move |_| {
                                    pending_passkey.set(Some((id2.clone(), label2.clone())));
                                    confirm_passkey.set(Some(ConfirmSpec::new(
                                        "Revoke this passkey",
                                        label2.clone(),
                                        "Nobody can log in with this key any more. Somebody who has no \
                                         other key is locked out until they are invited again.",
                                        Reversibility::Irreversible,
                                        "Revoke passkey",
                                    ).danger()
                                    .authz("If you logged in a while ago, garmr asks you to log in again \
                                            first. It is written to the audit ledger under your name.")));
                                }>"Revoke"</button></td>
                            </tr>
                        }
                    }).collect_view().into_any())
            }}
            <ui::ConfirmDialog spec=confirm_passkey on_confirm=move || {
                if let Some((id, label)) = pending_passkey.get() { revoke(id, label); }
            }/>
        </section>
    }.into_any()
}

/// Ending every session at once, for when a logged-in computer is gone. It stands by
/// itself because a server with single sign-on alone has sessions but no passkeys.
fn sessions_section(store: Store) -> AnyView {
    let confirm_all = RwSignal::new(Option::<ConfirmSpec>::None);
    let revoke_all = move || {
        leptos::task::spawn_local(async move {
            match api::send_post("/auth/sessions/revoke-all", serde_json::json!({})).await {
                Ok(_) => store.log_activity("Everybody was logged out", true, "you too", None),
                Err(e) => store.log_activity(
                    "Logging everybody out failed",
                    false,
                    api::clean(&e.message),
                    None,
                ),
            }
        });
    };
    view! {
        <section class="sect">
            <h2>"Everybody who is logged in"</h2>
            <div class="row">
                <button class="btn ghost" on:click=move |_| confirm_all.set(Some(
                    ConfirmSpec::new(
                        "Log everybody out",
                        "everybody who is logged in, and you",
                        "Everybody is logged out at once, in the middle of what they are doing.",
                        Reversibility::Reversible("each of you logs in again".into()),
                        "Log everybody out",
                    ).danger().typed("LOG OUT ALL")
                    .authz("If you logged in a while ago, garmr asks you to log in again first. \
                            It is written to the audit ledger under your name.")
                ))>"Log everybody out"</button>
                <ui::ConfirmDialog spec=confirm_all on_confirm=move || revoke_all()/>
                <span class="dimtext">"You too. Do this if somebody may have got hold of a computer that was logged in."</span>
            </div>
        </section>
    }.into_any()
}

/// Invitations: a link that lets one person register their own key, as the name and
/// role an admin chose. The link is in the answer that creates it and nowhere else.
fn invitations_section(store: Store) -> AnyView {
    let sent = super::Fetch::new();
    sent.load("/admin/enrolments".into());
    let user = RwSignal::new(String::new());
    let role = RwSignal::new("analyst".to_string());
    let busy = RwSignal::new(false);
    let link = RwSignal::new(Option::<String>::None);
    let err = RwSignal::new(Option::<api::ApiError>::None);
    let act = move |path: &'static str, body: Value, done: &'static str| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        leptos::task::spawn_local(async move {
            let r = api::send_post(path, body).await;
            busy.set(false);
            match r {
                Ok(v) => {
                    store.log_activity(done, true, String::new(), None);
                    link.set(Some(api::s(&v, "link")).filter(|l| !l.is_empty()));
                    user.set(String::new());
                    sent.load("/admin/enrolments".into());
                }
                Err(e) => {
                    store.log_activity("Changing an invitation failed", false, e.to_string(), None);
                    err.set(Some(e));
                }
            }
        });
    };
    let invite = move || {
        act(
            "/admin/enrolments",
            serde_json::json!({
                "user": user.get_untracked().trim(),
                "role": role.get_untracked(),
            }),
            "Invitation created",
        )
    };
    view! {
        // Without passkeys there is nothing to invite anybody to.
        {move || store.caps.get().is_some_and(|c| c.passkey_enabled()).then(|| view! {
            <section class="sect">
                <h2>"Invitations"</h2>
                <p class="dimtext">"An invitation is a link that works once. Whoever opens it registers their own key and signs in with the name and role you choose here."</p>
                <div class="card">
                    <div class="form-grid">
                        <label>"Name"
                            <input placeholder="anna" prop:value=move || user.get()
                                on:input=move |ev| user.set(event_target_value(&ev))/>
                        </label>
                        <label>"Role"
                            <select on:change=move |ev| role.set(event_target_value(&ev))>
                                {[("viewer", "Viewer: reads"), ("analyst", "Analyst: works the cases"), ("admin", "Admin: changes garmr")]
                                    .into_iter().map(|(r, label)| view! {
                                        <option value=r selected=move || role.get() == r>{label}</option>
                                    }).collect_view()}
                            </select>
                        </label>
                    </div>
                    <div class="row">
                        <button class="btn primary" prop:disabled=move || busy.get() || user.get().trim().is_empty()
                            on:click=move |_| invite()>"Create invitation"</button>
                        {move || err.get().map(super::error_state)}
                    </div>
                    {move || link.get().map(|l| {
                        let copied = l.clone();
                        view! {
                            <div class="banner warn">
                                <strong>"Send this to them, and to nobody else. It is not shown again."</strong>
                                <div class="row host-cmd">
                                    <code class="mono grow">{l}</code>
                                    <button class="btn sm" on:click=move |_| copy_to_clipboard(&copied)>"Copy"</button>
                                </div>
                            </div>
                        }
                    })}
                </div>
                {sent.framed("enrolments", "Nobody has been invited in the last month.", move |rows| {
                    super::table(&["name", "role", "status", "invited by", "valid until", ""],
                        rows.into_iter().map(|e| {
                            let id = api::s(&e, "id");
                            let status = api::s(&e, "status");
                            let pending = status == "pending";
                            view! {
                                <tr>
                                    <td class="mono">{api::s(&e, "user")}</td>
                                    <td>{ui::pill("dim", api::s(&e, "role"))}</td>
                                    <td>{ui::pill(if status == "used" { "pass" } else { "dim" }, status)}</td>
                                    <td>{api::s(&e, "created_by")}</td>
                                    <td class="time">{when::ms(api::num(&e, "expires_at") * 1000, when::Precision::Minute)}</td>
                                    <td>{pending.then(|| view! {
                                        <button class="btn ghost sm" prop:disabled=move || busy.get()
                                            on:click=move |_| act("/admin/enrolments/revoke",
                                                serde_json::json!({ "id": id.clone() }), "Invitation withdrawn")>"Withdraw"</button>
                                    })}</td>
                                </tr>
                            }
                        }).collect_view().into_any())
                })}
            </section>
        })}
    }
    .into_any()
}

/// Render the next action for an unfinished setup step.
///
/// Console work gets a button that routes to the exact tab or area; host-only
/// work gets the exact command with a Copy button and the prerequisite that must
/// hold first, because the console genuinely cannot do it and offering a button
/// would be a dead end.
fn setup_action_view(store: Store, action: SetupAction) -> AnyView {
    match action {
        SetupAction::SystemTab { tab, label } => view! {
            <button class="btn"
                on:click=move |_| store.nav.set_query(format!("tab={tab}"))>{label}</button>
        }
        .into_any(),
        SetupAction::ConsoleArea { area, label } => view! {
            <button class="btn" on:click=move |_| {
                let target = match area {
                    "data-sources" => Area::DataSources.home(),
                    _ => Area::System.home(),
                };
                store.nav.go(target);
            }>{label}</button>
        }
        .into_any(),
        SetupAction::Page { href, label } => view! {
            // A real link: middle-click and "open in new tab" work, and the
            // passkey ceremony needs its own page rather than a tab that is empty
            // precisely because no passkey exists yet.
            <a class="btn" href=href>{label}</a>
        }
        .into_any(),
        SetupAction::Host {
            command,
            prerequisite,
            label,
        } => view! {
            <div class="host-step">
                <div class="dimtext">{label}": "{prerequisite}</div>
                <div class="row host-cmd">
                    <code class="mono grow">{command}</code>
                    <button class="btn sm" aria-label=format!("Copy the command {command}")
                        on:click=move |_| copy_to_clipboard(command)>"Copy"</button>
                </div>
            </div>
        }
        .into_any(),
        SetupAction::Informational => ().into_any(),
    }
}

/// Copy `text` to the clipboard. Best-effort: the async clipboard API is
/// permission-gated, and a failure is not worth interrupting setup over.
fn copy_to_clipboard(text: &str) {
    if let Some(w) = web_sys::window() {
        let _ = w.navigator().clipboard().write_text(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model on your own network seldom has a key. That used to stand in red.
    #[test]
    fn a_missing_key_is_a_fault_only_where_one_is_needed() {
        assert_eq!(key_state(true, false).0, "bad");
        assert_eq!(key_state(false, false).0, "dim");
        assert_eq!(key_state(true, true).0, "pass");
    }

    /// What is only told of is not left to do.
    #[test]
    fn only_what_is_undone_waits_for_somebody() {
        let step = |id: &str, status: &str| serde_json::json!({ "id": id, "status": status });
        assert!(is_left(&step("backup", "incomplete")) && is_left(&step("storage", "failed")));
        for status in ["complete", "info", "optional"] {
            assert!(!is_left(&step("llm", status)), "{status}");
        }
    }

    /// A garmr that gets no events sees nothing, however well it is set up.
    #[test]
    fn a_server_without_events_is_not_all_set_up() {
        let step = |status: &str| serde_json::json!({ "id": "data_sources", "status": status });
        assert!(is_left(&step("info")));
        assert!(!is_left(&step("complete")));
    }

    /// Being connected is a choice, and nothing to warn about. Being open is not.
    #[test]
    fn posture_warns_of_what_is_wrong_and_of_nothing_else() {
        let when_off = |key: &str| POSTURE.iter().find(|p| p.0 == key).unwrap().2 .0;
        assert_eq!(when_off("airgap"), "");
        assert_eq!(when_off("read_only"), "");
        assert_eq!(when_off("auth_enabled"), "warn");
        assert_eq!(when_off("audit_ledger_enabled"), "warn");
    }

    #[test]
    fn a_note_ends_in_one_full_stop() {
        assert_eq!(sentence("restart garmr"), "restart garmr.");
        assert_eq!(sentence("Restart garmr."), "Restart garmr.");
    }
}
