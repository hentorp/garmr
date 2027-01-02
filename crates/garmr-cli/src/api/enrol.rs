// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Enrolment links: how a colleague gets their own passkey.
//!
//! A passkey has to be registered in the browser of the person who will use it,
//! and registering one takes an admin. Put together, that meant handing a new
//! colleague the admin token, or sitting down at their machine and typing it in.
//!
//! An admin now creates a link with a name and a role already decided. Whoever
//! opens it can do exactly one thing: register one passkey, for that name, at that
//! role, once, before it expires. Nothing the link's holder sends can change who
//! or what the key is for.
//!
//! The secret in the link is shown once and only its digest is stored, so a copy
//! of the state database holds no usable link. It travels in the URL FRAGMENT,
//! which a browser never sends: it reaches no proxy log and no `Referer`.
//!
//! | Route | Who |
//! |---|---|
//! | `POST /admin/enrolments` | admin, step-up: create a link |
//! | `GET /admin/enrolments` | admin: the links and their state, no secrets |
//! | `POST /admin/enrolments/revoke` | admin: withdraw one |
//! | `POST /auth/enrol/start` | the link's holder: who am I, and a challenge |
//! | `POST /auth/enrol/finish` | the link's holder: register the key |

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::Engine;
use garmr_core::{Principal, Role};
use serde::{Deserialize, Serialize};

use super::passkey::{self, require_step_up, role_str, wa, StoredCred};
use super::ticket::Purpose;
use super::{bad, oops, ApiResult, ApiState};

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;
const STORE_KEY: &str = "enrolments";
/// Recognisable, so a link pasted into the wrong place can be found and a secret
/// scanner can be taught it.
const TOKEN_PREFIX: &str = "garmr_enrol_";
/// Long enough for a colleague in another time zone, short enough that a link left
/// in a chat is soon worthless.
const DEFAULT_HOURS: i64 = 24;
const MAX_HOURS: i64 = 7 * 24;
/// How long a used, withdrawn or expired link stays in the list. The ledger is the
/// permanent record; this is only so an admin can see what became of a recent one.
const KEEP_SECS: i64 = 30 * 86_400;

#[derive(Serialize, Deserialize, Clone)]
struct Enrolment {
    id: String,
    /// Digest of the one-time secret. See [`digest`].
    digest: [u8; 32],
    user: String,
    role: Role,
    created: i64,
    created_by: String,
    expires_at: i64,
    #[serde(default)]
    used_at: Option<i64>,
    #[serde(default)]
    revoked_at: Option<i64>,
}

impl Enrolment {
    fn status(&self, now: i64) -> &'static str {
        if self.used_at.is_some() {
            "used"
        } else if self.revoked_at.is_some() {
            "revoked"
        } else if self.expires_at <= now {
            "expired"
        } else {
            "pending"
        }
    }

    /// Everything about the link except what would let someone use it.
    fn json(&self, now: i64) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "user": self.user,
            "role": role_str(self.role),
            "status": self.status(now),
            "created": self.created,
            "created_by": self.created_by,
            "expires_at": self.expires_at,
            "used_at": self.used_at,
            "revoked_at": self.revoked_at,
        })
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The stored form of a link's secret. A plain hash is enough: the secret is 244
/// random bits, so there is nothing to guess at, and a context string keeps the
/// digest from meaning anything anywhere else.
fn digest(token: &str) -> blake3::Hash {
    blake3::Hash::from_bytes(blake3::derive_key(
        "garmr 2027-01 enrolment link v1",
        token.as_bytes(),
    ))
}

fn load(state: &garmr_store::StateStore) -> Result<Vec<Enrolment>, (StatusCode, String)> {
    match state.auth_get(STORE_KEY).map_err(oops)? {
        None => Ok(Vec::new()),
        Some(b) => serde_json::from_slice(&b).map_err(oops),
    }
}

fn save(
    state: &garmr_store::StateStore,
    list: &mut Vec<Enrolment>,
) -> Result<(), (StatusCode, String)> {
    let cutoff = now() - KEEP_SECS;
    list.retain(|e| e.expires_at > cutoff);
    let bytes = serde_json::to_vec(list).map_err(oops)?;
    state.auth_put(STORE_KEY, &bytes).map_err(oops)
}

/// The pending link a secret belongs to. One answer for every failure: telling
/// "expired" from "never existed" would confirm to a guesser that they guessed.
fn find_pending(list: &[Enrolment], token: &str) -> Result<usize, (StatusCode, String)> {
    let want = digest(token);
    let now = now();
    list.iter()
        .position(|e| blake3::Hash::from_bytes(e.digest) == want && e.status(now) == "pending")
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "this enrolment link is not valid: it may have been used already or expired. \
             Ask for a new one"
                .to_string(),
        ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateReq {
    user: String,
    /// Viewer when left out: the least a link can give is what an admin gets by not
    /// thinking about it.
    #[serde(default)]
    role: Option<Role>,
    #[serde(default)]
    expires_in_hours: Option<i64>,
}

/// POST /admin/enrolments — create a link. Admin-gated, step-up, audited.
///
/// Step-up for the same reason registering a passkey takes it: this decides who can
/// log in from now on, which is more than a borrowed session should be able to do.
pub(super) async fn create(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<CreateReq>,
) -> ApiResult {
    let w = wa(&st)?;
    let who = super::auth::check_admin(&st, &headers)?;
    require_step_up(&st, &headers)?;
    // `normalize_user` reads an empty name as the built-in operator. For a link
    // meant for someone else that is never what was intended.
    if req.user.trim().is_empty() {
        return Err(bad("user is required"));
    }
    let user = passkey::normalize_user(&req.user)?;
    let role = req.role.unwrap_or(Role::Viewer);
    let hours = req.expires_in_hours.unwrap_or(DEFAULT_HOURS);
    if !(1..=MAX_HOURS).contains(&hours) {
        return Err(bad(format!("expires_in_hours must be 1–{MAX_HOURS}")));
    }
    let token = format!("{TOKEN_PREFIX}{}", B64.encode(super::session::rand32()));
    let created = now();
    let e = Enrolment {
        id: format!("enrol_{}", uuid::Uuid::new_v4()),
        digest: *digest(&token).as_bytes(),
        user,
        role,
        created,
        created_by: who.user.clone(),
        expires_at: created + hours * 3600,
        used_at: None,
        revoked_at: None,
    };
    let _g = w.guard();
    let mut list = load(&st.store.state)?;
    // Before the save, and a failure stops it: a link must never exist that the
    // ledger does not know about.
    st.record_admin(
        &who,
        garmr_audit::action::ENROLMENT_CREATE,
        "enrolment",
        Some(&e.id),
        Some(&format!(
            "enrolment link for {} ({}), valid {hours} h",
            e.user,
            role_str(e.role)
        )),
    )?;
    let meta = e.json(created);
    list.push(e);
    save(&st.store.state, &mut list)?;
    Ok(Json(serde_json::json!({
        "enrolment": meta,
        // The ONLY time the secret leaves the server.
        "link": format!("{}/login#enrol={token}", w.origin()),
        "warning": "send this link to that person only — it is shown once, works once, and logs in as them",
    })))
}

/// GET /admin/enrolments — admin-gated. Recent links and what became of them.
pub(super) async fn list(State(st): State<ApiState>, headers: HeaderMap) -> ApiResult {
    wa(&st)?;
    super::auth::check_admin(&st, &headers)?;
    let now = now();
    let rows: Vec<serde_json::Value> = load(&st.store.state)?
        .iter()
        .rev()
        .map(|e| e.json(now))
        .collect();
    Ok(Json(serde_json::json!({ "enrolments": rows })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IdReq {
    id: String,
}

/// POST /admin/enrolments/revoke — withdraw a pending link. Admin-gated, audited.
/// No step-up: it only ever takes access away, and the moment someone realises they
/// sent a link to the wrong person is not one to put a hurdle in.
pub(super) async fn revoke(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<IdReq>,
) -> ApiResult {
    let w = wa(&st)?;
    let who = super::auth::check_admin(&st, &headers)?;
    let _g = w.guard();
    let mut list = load(&st.store.state)?;
    let now = now();
    let e = list
        .iter_mut()
        .find(|e| e.id == req.id)
        .ok_or_else(|| bad("unknown enrolment"))?;
    if e.status(now) != "pending" {
        return Err(bad(format!("this link is already {}", e.status(now))));
    }
    e.revoked_at = Some(now);
    st.record_admin(
        &who,
        garmr_audit::action::ENROLMENT_REVOKE,
        "enrolment",
        Some(&e.id),
        Some(&format!("withdrew the enrolment link for {}", e.user)),
    )?;
    save(&st.store.state, &mut list)?;
    Ok(Json(serde_json::json!({"ok": true})))
}

/// The link's secret from a request body. In the body and never the query string,
/// for the reason it sits in the fragment of the link.
fn token_of(body: &serde_json::Value) -> Result<&str, (StatusCode, String)> {
    body.get("token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("missing token"))
}

/// POST /auth/enrol/start {token} — public; the secret is the authorization. Says
/// who the link is for and returns the options for navigator.credentials.create.
///
/// A refusal is traced and not written to the ledger: anyone can call this, and a
/// ledger append is an fsync.
pub(super) async fn start(
    State(st): State<ApiState>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let w = wa(&st)?;
    let list = load(&st.store.state)?;
    let i = find_pending(&list, token_of(&body)?)
        .inspect_err(|_| tracing::warn!("enrolment: a link that is not valid was opened"))?;
    let e = &list[i];
    let mut out = w.creation_options(&st.store.state, &e.user, Purpose::Enrol);
    out["user"] = e.user.clone().into();
    out["role"] = role_str(e.role).into();
    out["expires_at"] = e.expires_at.into();
    Ok(Json(out))
}

/// POST /auth/enrol/finish {token, ceremony_id, label?, response} — public; the
/// secret is the authorization. Registers the key and uses up the link.
///
/// The name and the role come from the stored link and from nowhere else; whatever
/// the body says about them is not read.
pub(super) async fn finish(
    State(st): State<ApiState>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let w = wa(&st)?;
    let token = token_of(&body)?;
    // Checked before the key is looked at, so an invalid link costs nothing more.
    find_pending(&load(&st.store.state)?, token)?;
    let reg = w.verify_registration(&body, Purpose::Enrol)?;
    let label = body
        .get("label")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("passkey")
        .chars()
        .take(64)
        .collect();

    // Checked again under the lock: two browsers holding the same link must not
    // both get past this line.
    let _g = w.guard();
    let mut list = load(&st.store.state)?;
    let i = find_pending(&list, token)?;
    let e = list[i].clone();
    let cred = StoredCred::new(reg, e.user.clone(), e.role, label);
    let who = Principal {
        user: e.user.clone(),
        role: e.role,
    };
    passkey::add_cred(&st.store.state, cred, |cred, total| {
        st.record_change(
            "enrolment_link",
            &who,
            garmr_audit::action::PASSKEY_REGISTER,
            "passkey",
            Some(&cred.user),
            Some(&format!(
                "{} with the link {} from {}",
                passkey::registered_note(cred, total),
                e.id,
                e.created_by
            )),
        )?;
        // Used up BEFORE the key is stored. The two are separate writes, and a
        // crash in between may cost a link but must never leave one that still
        // works after it has made a key.
        list[i].used_at = Some(now());
        save(&st.store.state, &mut list)
    })?;
    tracing::info!(user = %e.user, role = role_str(e.role), "passkey registered with an enrolment link");
    Ok(Json(serde_json::json!({
        "ok": true,
        "user": e.user,
        "role": role_str(e.role),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testkit::{ledger_records, Reply, Server, Setup, TestKey, ORIGIN, RP};
    use serde_json::json;

    fn link(token: &str, expires_at: i64) -> Enrolment {
        Enrolment {
            id: "enrol_1".into(),
            digest: *digest(token).as_bytes(),
            user: "anna".into(),
            role: Role::Viewer,
            created: 0,
            created_by: "operator".into(),
            expires_at,
            used_at: None,
            revoked_at: None,
        }
    }

    #[test]
    fn only_a_pending_link_is_found_and_every_refusal_reads_the_same() {
        let good = link("t", now() + 60);
        assert!(find_pending(std::slice::from_ref(&good), "t").is_ok());
        let mut used = good.clone();
        used.used_at = Some(1);
        let mut revoked = good.clone();
        revoked.revoked_at = Some(1);
        let expired = link("t", now() - 1);
        let wrong = find_pending(std::slice::from_ref(&good), "other").unwrap_err();
        for dead in [used, revoked, expired] {
            assert_eq!(find_pending(&[dead], "t").unwrap_err(), wrong);
        }
    }

    #[test]
    fn neither_the_stored_link_nor_its_listing_holds_the_secret() {
        let token = "garmr_enrol_secret";
        let e = link(token, now() + 60);
        let stored = serde_json::to_string(&e).unwrap();
        assert!(!stored.contains(token), "{stored}");
        let listed = e.json(now()).to_string();
        assert!(!listed.contains("digest"), "{listed}");
        // The digest presented as if it were the secret opens nothing.
        let hex = digest(token).to_hex().to_string();
        assert!(find_pending(&[e], &hex).is_err());
    }

    // -------------------------------------- through the whole API, end to end --

    const ADMIN: &[(&str, &str)] = &[("authorization", "Bearer adm1n")];

    async fn server() -> Server {
        Server::start(Setup {
            tokens: vec![
                ("admin", Role::Admin, "adm1n"),
                ("api", Role::Analyst, "analyst"),
            ],
            passkeys: true,
            ..Default::default()
        })
        .await
    }

    /// Create a link → (its id, the secret in it).
    async fn invite(srv: &Server, body: serde_json::Value) -> (String, String) {
        let r = srv.post("/admin/enrolments", ADMIN, &body).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let made = r.json();
        let link = made["link"].as_str().unwrap();
        // In the fragment, which never reaches a server.
        let token = link
            .strip_prefix(&format!("{ORIGIN}/login#enrol="))
            .unwrap_or_else(|| panic!("{link}"));
        (
            made["enrolment"]["id"].as_str().unwrap().to_string(),
            token.to_string(),
        )
    }

    async fn open(srv: &Server, token: &str) -> Reply {
        srv.post("/auth/enrol/start", &[], &json!({ "token": token }))
            .await
    }

    /// Go through the ceremony a second later than `start`, with `extra` in the body.
    async fn finish(
        srv: &Server,
        token: &str,
        start: &serde_json::Value,
        key: &TestKey,
        extra: serde_json::Value,
    ) -> Reply {
        let mut body = key.attest(start, ORIGIN, RP);
        body["token"] = token.into();
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        srv.post("/auth/enrol/finish", &[], &body).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_colleague_gets_their_own_login_without_the_admin_token() {
        let srv = server().await;
        let (id, token) = invite(&srv, json!({ "user": "Anna" })).await;

        let start = open(&srv, &token).await.json();
        assert_eq!(start["user"], "anna");
        assert_eq!(start["role"], "viewer", "the least, when nothing was said");

        // Whatever the holder claims about themselves is not read.
        let key = TestKey::new();
        let claim = json!({ "user": "henrik", "role": "admin", "label": "blue key" });
        let done = finish(&srv, &token, &start, &key, claim).await;
        assert_eq!(done.status, 200, "{}", done.text);
        assert_eq!(done.json()["role"], "viewer");

        let session = srv.login(&key).await;
        let me = srv
            .get("/auth/status", &[("cookie", &session)])
            .await
            .json();
        assert_eq!(
            (&me["user"], &me["role"]),
            (&json!("anna"), &json!("viewer"))
        );

        // Once. Not for a second key, and not for a second look.
        assert_eq!(open(&srv, &token).await.status, 401);
        let second = finish(&srv, &token, &start, &TestKey::new(), json!({})).await;
        assert_eq!(second.status, 401);

        let listed = srv.get("/admin/enrolments", ADMIN).await;
        assert_eq!(listed.json()["enrolments"][0]["status"], "used");
        assert!(!listed.text.contains(&token), "{}", listed.text);
        // Both halves are on record, tied together by the link's id.
        assert_eq!(ledger_records(&["auth.enrolment_create", &id]).len(), 1);
        assert_eq!(ledger_records(&["auth.passkey_register", &id]).len(), 1);
        assert!(ledger_records(&[&token]).is_empty(), "never the secret");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_opened_twice_at_once_makes_one_key() {
        let srv = server().await;
        let (_, token) = invite(&srv, json!({ "user": "anna" })).await;
        let start = open(&srv, &token).await.json();
        let other = open(&srv, &token).await.json();
        let (a, b) = (TestKey::new(), TestKey::new());
        let (ra, rb) = tokio::join!(
            finish(&srv, &token, &start, &a, json!({})),
            finish(&srv, &token, &other, &b, json!({})),
        );
        let mut got = [ra.status, rb.status];
        got.sort();
        assert_eq!(got, [200, 401]);
        let keys = passkey::load_creds(&srv.state.store.state).unwrap();
        assert_eq!(keys.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_attempt_leaves_the_link_usable() {
        // A cancelled prompt or the wrong key must not send them back to the admin.
        let srv = server().await;
        let (_, token) = invite(&srv, json!({ "user": "anna" })).await;
        let start = open(&srv, &token).await.json();
        let key = TestKey::new();
        let mut wrong = key.attest(&start, "https://evil.test", RP);
        wrong["token"] = token.clone().into();
        let r = srv.post("/auth/enrol/finish", &[], &wrong).await;
        assert_eq!(r.status, 400, "{}", r.text);
        let r = finish(&srv, &token, &start, &key, json!({})).await;
        assert_eq!(r.status, 200, "{}", r.text);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_withdrawn_or_expired_link_is_dead() {
        let srv = server().await;
        let (id, withdrawn) = invite(&srv, json!({ "user": "anna", "role": "admin" })).await;
        let (_, expired) = invite(&srv, json!({ "user": "bo", "expires_in_hours": 1 })).await;
        let started = open(&srv, &withdrawn).await.json();
        let revoke = json!({ "id": id });
        let r = srv.post("/admin/enrolments/revoke", ADMIN, &revoke).await;
        assert_eq!(r.status, 200, "{}", r.text);
        // Also when it was already open in a browser.
        let r = finish(&srv, &withdrawn, &started, &TestKey::new(), json!({})).await;
        assert_eq!(r.status, 401, "{}", r.text);
        assert_eq!(ledger_records(&["auth.enrolment_revoke", &id]).len(), 1);

        let mut list = load(&srv.state.store.state).unwrap();
        list[1].expires_at = now() - 1;
        save(&srv.state.store.state, &mut list).unwrap();
        assert_eq!(open(&srv, &expired).await.status, 401);
        assert!(passkey::load_creds(&srv.state.store.state)
            .unwrap()
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_an_admin_creates_links_and_only_sensible_ones() {
        let srv = server().await;
        let path = "/admin/enrolments";
        let anna = json!({ "user": "anna" });
        let analyst: &[(&str, &str)] = &[("authorization", "Bearer analyst")];
        for who in [&[][..], analyst] {
            assert_eq!(srv.post(path, who, &anna).await.status, 401);
            assert_eq!(srv.get(path, who).await.status, 401);
        }
        for bad in [
            json!({ "user": " " }),
            json!({ "user": "anna\u{202e}" }),
            json!({ "user": "anna", "expires_in_hours": 0 }),
            json!({ "user": "anna", "expires_in_hours": 1000 }),
        ] {
            assert_eq!(srv.post(path, ADMIN, &bad).await.status, 400, "{bad}");
        }
        // A misspelt field must not quietly become the default.
        let typo = json!({ "user": "anna", "expires_in_hour": 1 });
        assert_eq!(srv.post(path, ADMIN, &typo).await.status, 422);
        assert!(load(&srv.state.store.state).unwrap().is_empty());
    }
}
