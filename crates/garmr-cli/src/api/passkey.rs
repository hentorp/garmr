// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Passkey / WebAuthn login for the console — ES256 (P-256) authenticators
//! (YubiKey, platform passkeys), pure-Rust crypto (p256 + sha2 + ciborium), no
//! openssl. Runtime-enabled when `GARMR_WEBAUTHN_RP_ID` is set; otherwise the
//! surface stays token-only exactly as before.
//!
//! Flow: the operator registers an authenticator once (bootstrapped with the
//! admin bearer token, or through an enrolment link, see [`super::enrol`]), then
//! logs in with it — a hardware-verified assertion whose success mints a signed,
//! HttpOnly session cookie (see [`super::session`]). Machines keep using the
//! bearer token. WebAuthn requires HTTPS + a real hostname, so garmr sits behind
//! `tailscale serve` (https://<host>.ts.net).
//!
//! Security notes: we verify the assertion the way the spec requires — the
//! clientDataJSON `type`/`challenge`/`origin`, the authenticatorData rpIdHash +
//! user-presence flag, the ES256 signature over `authData || SHA256(clientData)`
//! with the registered public key, and a non-decreasing signature counter. We
//! DON'T verify attestation (the authenticator's model): the operator registers
//! their own key over an admin-authenticated channel, so possession — not
//! provenance — is what matters. Challenges are stateless, see [`super::ticket`].

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::session::{session_cookie_str, session_set_cookie};
use super::ticket::{Purpose, Ticket, TicketOffice};
use super::{bad, oops, ApiResult, ApiState};

/// base64url, no padding — WebAuthn's encoding for binary members.
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
/// Sensitive operations (credential/secret writes) require an interactive login
/// that happened within this window AND was user-verified (PIN/biometric) — a
/// stale or presence-only session must re-authenticate first (step-up).
const STEP_UP_WINDOW_SECS: i64 = 10 * 60;
/// Coalescing window for durable AUTH_LOGIN_FAILED auditing (issue #21). At most
/// one failed-login ledger append is written per window; the rest are traced.
/// Overridable via `GARMR_FAILED_LOGIN_AUDIT_SECS` (0 disables coalescing — every
/// failure writes durably, the pre-fix behaviour). See `FailedAuditThrottle`.
const FAILED_AUDIT_WINDOW_DEFAULT: Duration = Duration::from_secs(60);

use garmr_core::Role;

// ---------------------------------------------------------------- config -----

struct WebauthnCfg {
    rp_id: String,
    origin: String,
    rp_name: String,
}

impl WebauthnCfg {
    /// Built from the environment; `None` (→ passkey disabled) when
    /// `GARMR_WEBAUTHN_RP_ID` is unset. `GARMR_WEBAUTHN_ORIGIN` defaults to
    /// `https://<rp_id>`; both must be the exact browser origin/host the console
    /// is served at (e.g. rp_id `pve.example.ts.net`, origin
    /// `https://pve.example.ts.net`) or WebAuthn refuses to run.
    fn from_env() -> Option<Self> {
        let rp_id = env_trimmed("GARMR_WEBAUTHN_RP_ID")?;
        let origin = env_trimmed("GARMR_WEBAUTHN_ORIGIN")
            .map(|s| s.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("https://{rp_id}"));
        let rp_name = env_trimmed("GARMR_WEBAUTHN_RP_NAME").unwrap_or_else(|| "garmr".to_string());
        Some(Self {
            rp_id,
            origin,
            rp_name,
        })
    }
}

fn env_trimmed(k: &str) -> Option<String> {
    std::env::var(k)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ------------------------------------------------------------ shared state ---

/// The passkey subsystem: its config, the challenges it hands out, and the lock
/// that keeps the stored key list consistent.
pub(super) struct Webauthn {
    cfg: WebauthnCfg,
    tickets: TicketOffice,
    /// Serializes load-change-save of the passkey list. redb isolates single
    /// transactions, not that cycle, and a login writes the list too (signature
    /// counter, last use): without this, a login racing a revocation would save
    /// the revoked key straight back.
    lock: Mutex<()>,
}

impl Webauthn {
    /// Build from the environment; `None` when passkey is not configured.
    pub(super) fn from_env() -> Option<std::sync::Arc<Self>> {
        let cfg = WebauthnCfg::from_env()?;
        tracing::info!(rp_id = %cfg.rp_id, origin = %cfg.origin, "passkey (WebAuthn) login enabled");
        Some(std::sync::Arc::new(Self::with_cfg(cfg)))
    }

    fn with_cfg(cfg: WebauthnCfg) -> Self {
        Self {
            cfg,
            tickets: TicketOffice::new(CHALLENGE_TTL),
            lock: Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(rp_id: &str) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::with_cfg(WebauthnCfg {
            rp_id: rp_id.into(),
            origin: format!("https://{rp_id}"),
            rp_name: "garmr".into(),
        }))
    }

    /// The browser origin this passkey deployment is bound to (the same origin the
    /// CSRF guard must require) — the single source of truth so the two can never
    /// diverge (review MEDIUM: an RP_ID-only config defaults the origin here, and
    /// a separate env read would leave the CSRF guard's allowed-origin `None`).
    pub(super) fn origin(&self) -> &str {
        &self.cfg.origin
    }

    /// Hold this around any load-change-save of the passkey list. No `.await` may
    /// occur while it is held.
    pub(super) fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A fresh challenge → (ceremony id, challenge). Nothing is remembered: the
    /// ceremony id is a sealed ticket, and the challenge is derived from it.
    fn new_challenge(&self, purpose: Purpose) -> (String, String) {
        let t = self.tickets.issue(purpose);
        (self.tickets.seal(&t), self.tickets.secret("challenge", &t))
    }

    /// The challenge a ceremony id stands for, if it is ours, unexpired and for
    /// this purpose. Not consumed: that is [`spend`](Self::spend), once the
    /// response has been verified.
    fn challenge(&self, id: &str, want: Purpose) -> Option<(Ticket, String)> {
        let t = self.tickets.open(id, want)?;
        let challenge = self.tickets.secret("challenge", &t);
        Some((t, challenge))
    }

    /// Consume a ceremony whose response has been VERIFIED. Errors when it was
    /// already used, which is a replay.
    fn spend(&self, t: &Ticket) -> Result<(), (StatusCode, String)> {
        if self.tickets.spend(t) {
            Ok(())
        } else {
            Err(bad("unknown/expired ceremony"))
        }
    }

    /// The options a browser needs to create a credential for `user` (the argument
    /// of navigator.credentials.create), plus the ceremony id to send back.
    pub(super) fn creation_options(
        &self,
        state: &garmr_store::StateStore,
        user: &str,
        purpose: Purpose,
    ) -> serde_json::Value {
        // A stable per-user id lets one person hold several keys under one identity.
        let user_id = B64.encode(blake3::hash(user.as_bytes()).as_bytes());
        let (ceremony_id, challenge) = self.new_challenge(purpose);
        let exclude: Vec<serde_json::Value> = read_creds(state)
            .iter()
            .map(|c| serde_json::json!({"type":"public-key","id": c.id}))
            .collect();
        serde_json::json!({
            "ceremony_id": ceremony_id,
            "publicKey": {
                "rp": {"id": self.cfg.rp_id, "name": self.cfg.rp_name},
                "user": {"id": user_id, "name": user, "displayName": user},
                "challenge": challenge,
                "pubKeyCredParams": [{"type":"public-key","alg":-7}],
                "authenticatorSelection": {"userVerification":"preferred","residentKey":"discouraged"},
                "timeout": 120000,
                "attestation": "none",
                "excludeCredentials": exclude,
            }
        })
    }

    /// Verify what the browser returned from navigator.credentials.create, and
    /// consume the ceremony. Nothing is stored yet: see [`StoredCred::new`].
    pub(super) fn verify_registration(
        &self,
        body: &serde_json::Value,
        purpose: Purpose,
    ) -> Result<ParsedReg, (StatusCode, String)> {
        let ceremony_id = body
            .get("ceremony_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| bad("missing ceremony_id"))?;
        let (ticket, challenge) = self
            .challenge(ceremony_id, purpose)
            .ok_or_else(|| bad("unknown/expired ceremony"))?;
        let resp = body
            .get("response")
            .ok_or_else(|| bad("missing response"))?;
        let client_data = b64field(resp, "clientDataJSON")?;
        let attestation = b64field(resp, "attestationObject")?;
        check_client_data(
            &client_data,
            "webauthn.create",
            &challenge,
            &self.cfg.origin,
        )
        .map_err(bad)?;
        let reg = parse_registration(&attestation, &self.cfg.rp_id).map_err(bad)?;
        self.spend(&ticket)?;
        Ok(reg)
    }
}

/// Canonical lowercase role token (parses back via `Role::from_str`).
pub(super) fn role_str(r: Role) -> &'static str {
    match r {
        Role::Viewer => "viewer",
        Role::Analyst => "analyst",
        Role::Admin => "admin",
    }
}

/// Validate a passkey username: lowercase and plain, so two identities can never
/// differ only by case or by an invisible character. Empty → the legacy "operator"
/// identity (backward compatibility).
pub(super) fn normalize_user(raw: &str) -> Result<String, (StatusCode, String)> {
    let u = raw.trim().to_ascii_lowercase();
    if u.is_empty() {
        return Ok("operator".to_string());
    }
    if u.len() > 64
        || !u
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(bad("user must be 1–64 chars of [a-z0-9._-]"));
    }
    Ok(u)
}

// ------------------------------------------------------------ credentials ----

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct StoredCred {
    /// base64url credential id.
    pub(super) id: String,
    /// ES256 public-key coordinates (32 bytes each).
    x: Vec<u8>,
    y: Vec<u8>,
    sign_count: u32,
    label: String,
    created: i64,
    /// Named identity this credential logs in as. Defaults to the legacy
    /// "operator" for pre-existing credentials (backward compatible).
    #[serde(default = "default_user")]
    pub(super) user: String,
    /// Role minted on a successful assertion. Defaults to Admin for pre-existing
    /// credentials (the previous behaviour: every passkey was operator/Admin).
    #[serde(default = "default_admin")]
    role: Role,
    /// Unix time of the last successful login with this credential.
    #[serde(default)]
    last_used: Option<i64>,
    /// A disabled credential cannot log in (soft-revoke; kept for audit history).
    #[serde(default)]
    disabled: bool,
    /// Which event sources this identity may read. Absent = unrestricted, which
    /// is what every credential registered before this field existed decodes to.
    #[serde(default)]
    pub(super) sources: Option<Vec<String>>,
}

fn default_user() -> String {
    "operator".to_string()
}
fn default_admin() -> Role {
    Role::Admin
}

impl StoredCred {
    /// A newly registered key. Unrestricted in what it may read by default: a
    /// registration flow that silently confined a new passkey would lock an admin
    /// out of their own console.
    pub(super) fn new(reg: ParsedReg, user: String, role: Role, label: String) -> Self {
        Self {
            id: B64.encode(&reg.cred_id),
            x: reg.x,
            y: reg.y,
            sign_count: reg.count,
            label,
            created: chrono::Utc::now().timestamp(),
            user,
            role,
            last_used: None,
            disabled: false,
            sources: None,
        }
    }
}

/// The passkey list, for a caller that will SAVE it again. An unreadable list is
/// an error here: treating it as empty would let the next registration overwrite
/// every key there is.
pub(super) fn load_creds(
    state: &garmr_store::StateStore,
) -> Result<Vec<StoredCred>, (StatusCode, String)> {
    match state.auth_get("passkeys").map_err(oops)? {
        None => Ok(Vec::new()),
        Some(b) => serde_json::from_slice(&b).map_err(oops),
    }
}

/// The passkey list, for a caller that only looks. Unreadable reads as empty,
/// which for every such caller is the closed direction.
fn read_creds(state: &garmr_store::StateStore) -> Vec<StoredCred> {
    load_creds(state).unwrap_or_default()
}

/// A short, stable reference to a credential, for the session cookie. A hash,
/// because a credential id may be up to a kilobyte and a cookie may not.
pub(super) fn key_ref(cred_id: &str) -> String {
    blake3::hash(cred_id.as_bytes()).to_hex()[..32].to_string()
}

/// Whose key this is, if it is still registered and enabled.
pub(super) fn enabled_holder(
    state: &garmr_store::StateStore,
    key: &str,
) -> Option<garmr_core::Principal> {
    read_creds(state)
        .into_iter()
        .find(|c| !c.disabled && key_ref(&c.id) == key)
        .map(|c| garmr_core::Principal {
            user: c.user,
            role: c.role,
        })
}

/// The data scope for a logged-in passkey identity, read from the STORE on every
/// request rather than carried in the session cookie.
///
/// That costs a lookup and buys immediacy: narrowing an identity's sources takes
/// effect on the next request, instead of whenever the holder's cookie happens to
/// expire. A scope baked into the cookie would leave a window — up to the full
/// session TTL — in which a credential an admin has just confined still reads
/// everything, and that window is exactly the one that matters after a suspected
/// compromise.
///
/// Union across the identity's ACTIVE credentials: someone with two passkeys gets
/// what either grants, and a single unrestricted credential makes the identity
/// unrestricted. Disabled credentials contribute nothing, so disabling the wide
/// one narrows the identity immediately.
pub(super) fn data_scope_for(state: &garmr_store::StateStore, user: &str) -> garmr_core::DataScope {
    let creds = read_creds(state);
    let mine: Vec<&StoredCred> = creds
        .iter()
        .filter(|c| !c.disabled && c.user == user)
        .collect();
    if mine.is_empty() {
        // No active credential for this identity: read nothing rather than
        // everything. An SSO user never gets here, see `Sessions::data_scope`.
        return garmr_core::DataScope::Sources(Vec::new());
    }
    if mine.iter().any(|c| c.sources.is_none()) {
        return garmr_core::DataScope::Unrestricted;
    }
    let mut union: Vec<String> = mine
        .iter()
        .filter_map(|c| c.sources.clone())
        .flatten()
        .collect();
    union.sort();
    union.dedup();
    garmr_core::DataScope::Sources(union)
}

/// The named identities that own a passkey, with the role each logs in as.
///
/// Returns [`garmr_core::Principal`] — a type with nowhere to put a credential —
/// so the listing surface cannot expose key material even by mistake. Disabled
/// (soft-revoked) credentials are excluded: they cannot log in, so listing them
/// as available approvers would misrepresent who can act.
pub(super) fn passkey_principals(state: &garmr_store::StateStore) -> Vec<garmr_core::Principal> {
    read_creds(state)
        .into_iter()
        .filter(|c| !c.disabled)
        .map(|c| garmr_core::Principal {
            user: c.user,
            role: c.role,
        })
        .collect()
}

pub(super) fn save_creds(
    state: &garmr_store::StateStore,
    creds: &[StoredCred],
) -> Result<(), (StatusCode, String)> {
    let bytes = serde_json::to_vec(creds).map_err(oops)?;
    state.auth_put("passkeys", &bytes).map_err(oops)
}

// -------------------------------------------------------- ceremony crypto ----

/// The parsed, verified clientDataJSON facts we care about.
fn check_client_data(
    client_data: &[u8],
    want_type: &str,
    want_challenge_b64: &str,
    want_origin: &str,
) -> Result<(), String> {
    let v: serde_json::Value =
        serde_json::from_slice(client_data).map_err(|_| "clientDataJSON: not JSON".to_string())?;
    if v.get("type").and_then(|x| x.as_str()) != Some(want_type) {
        return Err("clientDataJSON: wrong type".into());
    }
    // Challenge is base64url(no-pad) in clientDataJSON; compare the strings.
    if v.get("challenge").and_then(|x| x.as_str()) != Some(want_challenge_b64) {
        return Err("clientDataJSON: challenge does not match".into());
    }
    if v.get("origin").and_then(|x| x.as_str()) != Some(want_origin) {
        return Err("clientDataJSON: wrong origin".into());
    }
    Ok(())
}

/// Verify + parse authenticatorData: rpIdHash == SHA256(rp_id), user-presence
/// flag set. Returns the signature counter and the flags byte.
fn check_auth_data(auth_data: &[u8], rp_id: &str) -> Result<(u32, u8), String> {
    if auth_data.len() < 37 {
        return Err("authenticatorData too short".into());
    }
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    if auth_data[0..32] != rp_hash[..] {
        return Err("authenticatorData: wrong rpIdHash".into());
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return Err("user-presence flag missing".into());
    }
    let count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    Ok((count, flags))
}

/// A newly-registered ES256 credential: its id, public-key coordinates, and the
/// authenticator's initial signature counter.
pub(super) struct ParsedReg {
    cred_id: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
    count: u32,
}

/// Extract the ES256 public key (x, y) from the attestedCredentialData in an
/// attestationObject's authData, plus the credential id. Verifies it's an EC2 /
/// P-256 / ES256 COSE key.
pub(super) fn parse_registration(
    attestation_object: &[u8],
    rp_id: &str,
) -> Result<ParsedReg, String> {
    let obj: ciborium::value::Value = ciborium::from_reader(attestation_object)
        .map_err(|_| "attestationObject: not CBOR".to_string())?;
    let auth_data = cbor_map_get(&obj, "authData")
        .and_then(|v| v.as_bytes())
        .ok_or("attestationObject: missing authData")?
        .clone();

    let (count, flags) = check_auth_data(&auth_data, rp_id)?;
    if flags & 0x40 == 0 {
        return Err("authData: missing attested credential data".into());
    }
    // attestedCredentialData: aaguid[16] | credIdLen[2] | credId | COSEKey
    if auth_data.len() < 55 {
        return Err("authData: attested credential data truncated".into());
    }
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let id_start = 55;
    let id_end = id_start + cred_id_len;
    if auth_data.len() < id_end {
        return Err("authData: credential id truncated".into());
    }
    let cred_id = auth_data[id_start..id_end].to_vec();

    let cose: ciborium::value::Value = ciborium::from_reader(&auth_data[id_end..])
        .map_err(|_| "COSE key: not CBOR".to_string())?;
    // kty(1)=2 EC2, alg(3)=-7 ES256, crv(-1)=1 P-256, x(-2), y(-3)
    let kty = cbor_int_get(&cose, 1).and_then(cbor_as_int);
    let alg = cbor_int_get(&cose, 3).and_then(cbor_as_int);
    let crv = cbor_int_get(&cose, -1).and_then(cbor_as_int);
    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err("only ES256/P-256 keys are supported".into());
    }
    let x = cbor_int_get(&cose, -2).and_then(|v| v.as_bytes()).cloned();
    let y = cbor_int_get(&cose, -3).and_then(|v| v.as_bytes()).cloned();
    match (x, y) {
        (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => Ok(ParsedReg {
            cred_id,
            x,
            y,
            count,
        }),
        _ => Err("COSE key is missing valid x/y".into()),
    }
}

/// Verify an ES256 assertion signature over `authData || SHA256(clientData)`.
fn verify_signature(
    x: &[u8],
    y: &[u8],
    auth_data: &[u8],
    client_data: &[u8],
    sig_der: &[u8],
) -> bool {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&sec1) else {
        return false;
    };
    let Ok(sig) = Signature::from_der(sig_der) else {
        return false;
    };
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data));
    vk.verify(&msg, &sig).is_ok()
}

// ---- CBOR helpers ----
fn cbor_map_get<'a>(
    v: &'a ciborium::value::Value,
    key: &str,
) -> Option<&'a ciborium::value::Value> {
    v.as_map()?.iter().find_map(|(k, val)| match k {
        ciborium::value::Value::Text(t) if t == key => Some(val),
        _ => None,
    })
}
fn cbor_int_get(v: &ciborium::value::Value, key: i128) -> Option<&ciborium::value::Value> {
    v.as_map()?.iter().find_map(|(k, val)| match k {
        ciborium::value::Value::Integer(i) if i128::from(*i) == key => Some(val),
        _ => None,
    })
}
fn cbor_as_int(v: &ciborium::value::Value) -> Option<i128> {
    match v {
        ciborium::value::Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

// ---------------------------------------------------------------- handlers ---

pub(super) fn wa(st: &ApiState) -> Result<&std::sync::Arc<Webauthn>, (StatusCode, String)> {
    st.webauthn
        .as_ref()
        .ok_or((StatusCode::NOT_FOUND, "passkey is not enabled".into()))
}

/// Is the caller an Admin (bearer admin token OR an Admin passkey session)? The
/// register bootstrap + admin surface accept either.
pub(super) fn is_admin(st: &ApiState, headers: &HeaderMap) -> bool {
    // bearer admin token
    if let Some(v) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let secret = v.strip_prefix("Bearer ").unwrap_or("");
        if st
            .auth
            .resolve(secret)
            .is_some_and(|p| p.role.allows(garmr_core::Role::Admin))
        {
            return true;
        }
    }
    // Scoped credential holding system:admin (break-glass recovery) → full admin.
    if super::credentials::system_admin_principal(st, headers).is_some() {
        return true;
    }
    // Admin browser session
    st.session(headers)
        .is_some_and(|s| s.role.allows(garmr_core::Role::Admin))
}

/// GET /auth/passkey/register/start — admin-gated. Options for creating a new
/// credential (the browser then calls navigator.credentials.create). `?user=`
/// names the identity the credential will log in as (display only; the
/// authoritative binding is set at finish).
pub(super) async fn register_start(
    State(st): State<ApiState>,
    axum::extract::Query(p): axum::extract::Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> ApiResult {
    let w = wa(&st)?;
    if !is_admin(&st, &headers) {
        return Err((StatusCode::UNAUTHORIZED, "requires admin".into()));
    }
    let user = normalize_user(p.get("user").map(String::as_str).unwrap_or(""))?;
    Ok(Json(w.creation_options(
        &st.store.state,
        &user,
        Purpose::Register,
    )))
}

/// POST /auth/passkey/register/finish — admin-gated. Stores the new credential.
pub(super) async fn register_finish(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let w = wa(&st)?;
    // Yield the Principal (not a bool) so the registration can be audited under a
    // real actor, fail-closed, BEFORE the credential is persisted.
    let who = super::auth::check_admin(&st, &headers)?;
    // Registration mints a NEW (Admin-by-default) login credential — the most
    // powerful credential write — so it requires step-up like every other
    // credential/secret mutation. The bootstrap path uses the admin bearer token,
    // which require_step_up exempts, so first-key enrollment still works.
    require_step_up(&st, &headers)?;
    let label = body
        .get("label")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("passkey")
        .to_string();
    let user = normalize_user(body.get("user").and_then(|v| v.as_str()).unwrap_or(""))?;
    let role: Role = body
        .get("role")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse())
        .transpose()
        .map_err(bad)?
        .unwrap_or(Role::Admin);
    let reg = w.verify_registration(&body, Purpose::Register)?;
    let cred = StoredCred::new(reg, user, role, label);
    let _g = w.guard();
    let total = add_cred(&st.store.state, cred, |cred, total| {
        st.record_admin(
            &who,
            garmr_audit::action::PASSKEY_REGISTER,
            "passkey",
            Some(&cred.user),
            Some(&registered_note(cred, total)),
        )
        .map(|_| ())
    })?;
    tracing::info!(count = total, "passkey registered");
    Ok(Json(serde_json::json!({"ok": true, "registered": total})))
}

/// Store a newly registered key → how many there are now. The caller holds
/// [`Webauthn::guard`].
///
/// `audit` runs BEFORE the save and a failure aborts it: this mints a durable login
/// credential, so it must never land without a tamper-evident record (the same
/// fail-closed order as the admin surface).
///
/// A person confined to some sources stays confined: a key without a list makes its
/// owner unrestricted (see [`data_scope_for`]), so a spare key would otherwise lift
/// the restriction without anyone having decided to.
pub(super) fn add_cred(
    state: &garmr_store::StateStore,
    mut cred: StoredCred,
    audit: impl FnOnce(&StoredCred, usize) -> Result<(), (StatusCode, String)>,
) -> Result<usize, (StatusCode, String)> {
    let mut creds = load_creds(state)?;
    if creds.iter().any(|c| c.id == cred.id) {
        return Err(bad("this key is already registered"));
    }
    if creds.iter().any(|c| !c.disabled && c.user == cred.user) {
        if let garmr_core::DataScope::Sources(s) = data_scope_for(state, &cred.user) {
            cred.sources = Some(s);
        }
    }
    audit(&cred, creds.len() + 1)?;
    creds.push(cred);
    save_creds(state, &creds)?;
    Ok(creds.len())
}

/// What the ledger says about a registration.
pub(super) fn registered_note(cred: &StoredCred, total: usize) -> String {
    format!(
        "registered credential '{}' for {} ({}) (total {total})",
        cred.label,
        cred.user,
        role_str(cred.role),
    )
}

/// GET /auth/passkey/login/start — public. Options for an assertion.
pub(super) async fn login_start(State(st): State<ApiState>) -> ApiResult {
    let w = wa(&st)?;
    let creds = read_creds(&st.store.state);
    if creds.is_empty() {
        return Err(bad("no passkey registered yet"));
    }
    let (ceremony_id, challenge) = w.new_challenge(Purpose::Login);
    let allow: Vec<serde_json::Value> = creds
        .iter()
        .map(|c| serde_json::json!({"type":"public-key","id": c.id}))
        .collect();
    Ok(Json(serde_json::json!({
        "ceremony_id": ceremony_id,
        "publicKey": {
            "challenge": challenge,
            "rpId": w.cfg.rp_id,
            "timeout": 120000,
            "userVerification": "preferred",
            "allowCredentials": allow,
        }
    })))
}

// ------------------------------------- anonymous failed-login DoS guard (#21) --
//
// `login_finish` is a PUBLIC, unauthenticated endpoint. Recording a durable,
// fsync-capable AUTH_LOGIN_FAILED ledger append on *every* failed attempt lets
// an anonymous caller force unbounded audit-ledger growth (append amplification)
// at request rate — a cheap DoS on the tamper-evident store.
//
// We keep brute-force visibility but move the per-attempt signal off the durable
// path: every failure emits a `tracing::warn!`, while the durable
// AUTH_LOGIN_FAILED record is coalesced to at most one per coalescing window
// (`FAILED_AUDIT_WINDOW_DEFAULT`), annotated with how many failures it accounts
// for. A real brute-force run still
// lands a durable, tamper-evident record (once per window) that carries the true
// attempt count, but the ledger write rate is bounded by wall-clock, not by the
// attacker. The successful-login path is unchanged: it still writes durably every
// time (it is not attacker-amplifiable — a success requires a valid assertion).

/// Bounded, in-memory coalescer for anonymous failed-login audit writes. Pure
/// decision logic (no clock/lock of its own) so it is exhaustively unit-testable;
/// the global instance below owns the clock + lock.
struct FailedAuditThrottle {
    /// When the last durable AUTH_LOGIN_FAILED record was written.
    last_durable: Option<Instant>,
    /// Failures observed since that durable write, awaiting the next window.
    suppressed: u64,
}

impl FailedAuditThrottle {
    /// Register a failed attempt seen at `now`. Returns `Some(n)` when a durable
    /// record should be written now, where `n (>= 1)` is the number of failures
    /// that record accounts for (this one plus any coalesced since the last
    /// durable write); returns `None` when the failure is coalesced (tracing
    /// only). The first failure in each window writes durably; further failures
    /// within the same window are counted and folded into the next durable
    /// record. A zero-length window disables coalescing (every failure durable).
    fn observe(&mut self, now: Instant, window: Duration) -> Option<u64> {
        self.suppressed = self.suppressed.saturating_add(1);
        let due = match self.last_durable {
            None => true,
            Some(t) => now.duration_since(t) >= window,
        };
        if due {
            let n = self.suppressed;
            self.suppressed = 0;
            self.last_durable = Some(now);
            Some(n)
        } else {
            None
        }
    }
}

/// Process-wide throttle state. Single daemon process, so an in-memory guard is
/// sufficient and correct across the shared async handler.
static FAILED_LOGIN_AUDIT: Mutex<FailedAuditThrottle> = Mutex::new(FailedAuditThrottle {
    last_durable: None,
    suppressed: 0,
});

/// The active coalescing window, `GARMR_FAILED_LOGIN_AUDIT_SECS` overriding the
/// default (0 → every failure writes durably, restoring pre-#21 behaviour).
fn failed_audit_window() -> Duration {
    match env_trimmed("GARMR_FAILED_LOGIN_AUDIT_SECS").and_then(|s| s.parse::<u64>().ok()) {
        Some(secs) => Duration::from_secs(secs),
        None => FAILED_AUDIT_WINDOW_DEFAULT,
    }
}

/// Record an anonymous failed login: always trace, but write the durable ledger
/// record only when the throttle says this attempt's window is due.
fn audit_failed_login(msg: &str) {
    tracing::warn!(reason = %msg, "passkey login failed");
    let window = failed_audit_window();
    let decision = FAILED_LOGIN_AUDIT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observe(Instant::now(), window);
    let Some(n) = decision else { return };
    // Preserve the true attempt count in the durable record when failures were
    // coalesced, so brute-force volume is still visible to a ledger reader.
    let reason = if n > 1 {
        format!(
            "{msg} ({n} failed passkey logins in the last {}s)",
            window.as_secs()
        )
    } else {
        msg.to_string()
    };
    crate::audit::record_best_effort(
        garmr_audit::AuditRecord::new(garmr_audit::action::AUTH_LOGIN_FAILED, "session")
            .actor(garmr_audit::ActorType::Human, "unknown", None)
            .auth_method("passkey")
            .outcome(garmr_audit::Outcome::Failure)
            .reason(reason),
    );
}

/// POST /auth/passkey/login/finish — public. Verifies the assertion and, on
/// success, sets the session cookie.
pub(super) async fn login_finish(
    State(st): State<ApiState>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let out = login_finish_inner(&st, &body);
    // Audit auth outcomes best-effort (never block a login on the ledger). This
    // closes the recon gap where auth success/failure was tracing-only.
    match &out {
        Ok(ok) => crate::audit::record_best_effort(
            garmr_audit::AuditRecord::new(garmr_audit::action::AUTH_LOGIN, "session")
                .actor(
                    garmr_audit::ActorType::Human,
                    ok.user.clone(),
                    Some(role_str(ok.role)),
                )
                .auth_method("passkey")
                .outcome(garmr_audit::Outcome::Success),
        ),
        // Route the anonymous failed-attempt signal off the durable ledger path
        // (issue #21): trace every failure, coalesce the durable record. See
        // `audit_failed_login` / `FailedAuditThrottle` above.
        Err((_, msg)) => audit_failed_login(msg),
    }
    match out {
        Ok(ok) => (
            [(header::SET_COOKIE, ok.cookie)],
            Json(serde_json::json!({"ok": true, "user": ok.user, "role": role_str(ok.role)})),
        )
            .into_response(),
        Err((code, msg)) => (code, msg).into_response(),
    }
}

fn login_finish_inner(
    st: &ApiState,
    body: &serde_json::Value,
) -> Result<LoginOk, (StatusCode, String)> {
    let w = wa(st)?;
    let ceremony_id = body
        .get("ceremony_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("missing ceremony_id"))?;
    let (ticket, challenge) = w
        .challenge(ceremony_id, Purpose::Login)
        .ok_or_else(|| bad("unknown/expired ceremony"))?;
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("missing id"))?;
    let resp = body
        .get("response")
        .ok_or_else(|| bad("missing response"))?;
    let client_data = b64field(resp, "clientDataJSON")?;
    let auth_data = b64field(resp, "authenticatorData")?;
    let signature = b64field(resp, "signature")?;

    // Held from the load to the save below, so a revocation cannot fall in between
    // and be undone by this login's save.
    let _g = w.guard();
    let mut creds = load_creds(&st.store.state)?;
    let idx = creds
        .iter()
        .position(|c| c.id == id)
        .ok_or_else(|| bad("unknown credential"))?;
    if creds[idx].disabled {
        return Err((StatusCode::UNAUTHORIZED, "credential revoked".into()));
    }

    check_client_data(&client_data, "webauthn.get", &challenge, &w.cfg.origin).map_err(bad)?;
    let (count, flags) = check_auth_data(&auth_data, &w.cfg.rp_id).map_err(bad)?;
    if !verify_signature(
        &creds[idx].x,
        &creds[idx].y,
        &auth_data,
        &client_data,
        &signature,
    ) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "signature verification failed".into(),
        ));
    }
    // The signature proves possession of the key, so the ceremony is spent now: a
    // captured response cannot mint a second session.
    w.spend(&ticket)?;
    // Signature-counter cloning check: a non-zero counter must not go backwards.
    if count != 0 && count <= creds[idx].sign_count {
        return Err((
            StatusCode::UNAUTHORIZED,
            "signature counter went backwards (possible clone)".into(),
        ));
    }
    creds[idx].sign_count = count;
    creds[idx].last_used = Some(chrono::Utc::now().timestamp());
    let user = creds[idx].user.clone();
    let role = creds[idx].role;
    // User-Verification flag (0x04): a PIN/biometric was checked, not just
    // presence. Recorded on the session so step-up can require it for sensitive
    // operations while normal login stays UP-only (security-key compatible).
    let uv = flags & 0x04 != 0;
    tracing::info!(cred = %creds[idx].label, user = %user, "passkey login ok");
    save_creds(&st.store.state, &creds).ok();

    let session = st
        .sessions
        .as_ref()
        .ok_or_else(|| oops("passkey login without a session layer"))?
        .mint_passkey(&key_ref(&creds[idx].id), &user, role, uv);
    Ok(LoginOk {
        cookie: session_set_cookie(&session),
        user,
        role,
    })
}

/// A successful login: the Set-Cookie value plus the resolved identity (so the
/// outcome is audited under the real user, not a hardcoded "operator").
struct LoginOk {
    cookie: String,
    user: String,
    role: Role,
}

/// POST /auth/logout — clears the session cookie.
///
/// Audited (best-effort, attributed): a logout is the bookend of a session,
/// and an access review reconstructing "who was logged in when" needs both
/// ends. Best-effort like the other read-adjacent records — refusing to log a
/// user OUT because the ledger is unavailable would hold a session open
/// against its owner's will, which is backwards.
///
/// Without a valid session there is nothing to record: nobody was logged in. This
/// endpoint is public, and a ledger append is an fsync, so recording those too let
/// an anonymous loop grow the tamper-evident ledger at request rate.
pub(super) async fn logout(State(st): State<super::ApiState>, headers: HeaderMap) -> Response {
    if let Some(s) = st.session(&headers) {
        let method = format!("{}_session", s.method());
        crate::audit::record_best_effort(
            garmr_audit::AuditRecord::new(garmr_audit::action::AUTH_LOGOUT, "session")
                .actor(garmr_audit::ActorType::Human, s.user, None)
                .auth_method(&method)
                .outcome(garmr_audit::Outcome::Success),
        );
    }
    (
        [(header::SET_COOKIE, session_cookie_str("", 0))],
        Json(serde_json::json!({"ok": true})),
    )
        .into_response()
}

/// GET /auth/status — who am I (for the console to decide login vs app).
pub(super) async fn status(State(st): State<ApiState>, headers: HeaderMap) -> ApiResult {
    // The header wins over the cookie when both are sent, and a header that does not
    // resolve is not covered up by a cookie that does.
    let who = match headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => st
            .auth
            .resolve(v.strip_prefix("Bearer ").unwrap_or(""))
            .map(|p| (p, "token")),
        None => st.session(&headers).map(|s| (s.principal(), s.method())),
    };
    Ok(Json(serde_json::json!({
        "authenticated": who.is_some(),
        "user": who.as_ref().map(|(p, _)| p.user.as_str()).unwrap_or_default(),
        "role": who.as_ref().map(|(p, _)| role_str(p.role)),
        "method": who.as_ref().map(|(_, m)| *m).unwrap_or_default(),
        "passkey_enabled": st.webauthn.is_some(),
        "oidc_enabled": st.oidc.is_some(),
    })))
}

/// GET /login — the self-contained login page (plain HTML + JS, no WASM).
pub(super) async fn login_page(
    axum::extract::State(st): axum::extract::State<super::ApiState>,
) -> Html<String> {
    // The SSO button renders only when OIDC is actually configured: a button
    // that leads to a redirect-to-nowhere teaches operators to distrust the
    // login page. Static substitution, no templating engine — the page stays
    // a single reviewable file.
    let button = if st.oidc.is_some() {
        r#"<a class="sso" href="/auth/oidc/start">Log in with SSO</a>"#
    } else if st.webauthn.is_none() {
        // Without either, a page with nothing to press would be a dead end.
        concat!(
            r#"<a class="sso" href="/">Open garmr</a>"#,
            r#"<p class="hint">Passkeys are not set up on this server. If your browser asks for a "#,
            r#"password, paste your token there. The admin token goes under System, Access.</p>"#
        )
    } else {
        ""
    };
    let page = LOGIN_HTML.replace("<!--OIDC_BUTTON-->", button);
    // The same rule for the passkey half: on an SSO-only deployment those controls
    // could only ever fail.
    Html(if st.webauthn.is_some() {
        page
    } else {
        page.replace("<body>", "<body class=\"no-passkey\">")
    })
}

// ------------------------------------------- credential + session management --

/// Number of enabled credentials that log in at Admin — the count last-admin
/// protection must never let reach zero.
fn enabled_admin_count(creds: &[StoredCred]) -> usize {
    creds
        .iter()
        .filter(|c| !c.disabled && c.role.allows(Role::Admin))
        .count()
}

/// Enabled Admin-role passkeys registered in the store (for the setup-status
/// read model). 0 when passkeys were never registered.
pub(super) fn admin_passkey_count(state: &garmr_store::StateStore) -> usize {
    enabled_admin_count(&read_creds(state))
}

/// Enforce step-up for a sensitive operation (credential/secret write): an
/// interactive passkey session that authenticated within `STEP_UP_WINDOW_SECS`
/// AND was user-verified (PIN/biometric). A machine caller holding a valid admin
/// BEARER token is exempt — it is a pre-authorized, non-interactive credential,
/// not a browser session (forcing it through a passkey would break automation).
/// The caller must already be authorized (this is layered on top of `check_admin`).
pub(super) fn require_step_up(
    st: &ApiState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    // Machine bearer admin token → exempt.
    if let Some(v) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let secret = v.strip_prefix("Bearer ").unwrap_or("");
        if st
            .auth
            .resolve(secret)
            .is_some_and(|p| p.role.allows(Role::Admin))
        {
            return Ok(());
        }
    }
    // A host-minted system:admin (break-glass) credential is at least as strong a
    // human-approval signal as the env admin token → exempt from step-up.
    if super::credentials::system_admin_principal(st, headers).is_some() {
        return Ok(());
    }
    // Interactive session → must be recent AND user-verified. An SSO session never
    // is (see `Sessions::login_federated`), so this stays a passkey matter.
    if let Some(s) = st.session(headers) {
        let recent = chrono::Utc::now().timestamp() - s.auth_time < STEP_UP_WINDOW_SECS;
        if recent && s.uv {
            return Ok(());
        }
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "sensitive operation: re-authenticate with a user-verified passkey (PIN/biometric) first"
            .to_string(),
    ))
}

/// GET /auth/passkey/credentials — admin-gated. Registered credentials, metadata
/// only (never the raw public-key material).
pub(super) async fn credentials(State(st): State<ApiState>, headers: HeaderMap) -> ApiResult {
    let _ = wa(&st)?;
    super::auth::check_admin(&st, &headers)?;
    let creds = read_creds(&st.store.state);
    let rows: Vec<serde_json::Value> = creds
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "label": c.label,
                "user": c.user,
                "role": role_str(c.role),
                "created": c.created,
                "last_used": c.last_used,
                "disabled": c.disabled,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "credentials": rows,
        "enabled_admins": enabled_admin_count(&creds),
    })))
}

/// POST /auth/passkey/credentials/rename {id,label} — admin-gated, audited.
pub(super) async fn credential_rename(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let w = wa(&st)?;
    let who = super::auth::check_admin(&st, &headers)?;
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("missing id"))?
        .to_string();
    let label = body
        .get("label")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad("missing label"))?
        .to_string();
    let _g = w.guard();
    let mut creds = load_creds(&st.store.state)?;
    let c = creds
        .iter_mut()
        .find(|c| c.id == id)
        .ok_or_else(|| bad("unknown credential"))?;
    let old = c.label.clone();
    c.label = label.clone();
    st.record_admin(
        &who,
        garmr_audit::action::PASSKEY_RENAME,
        "passkey",
        Some(&id),
        Some(&format!("'{old}' -> '{label}'")),
    )?;
    save_creds(&st.store.state, &creds)?;
    Ok(Json(serde_json::json!({"ok": true})))
}

/// POST /auth/passkey/credentials/revoke {id} — admin-gated, STEP-UP required,
/// audited. Deletes the credential, refusing to remove the LAST enabled Admin
/// credential (lock-out protection). Sessions started with it end at once, because
/// a session is only good while the key behind it is registered; the holder's other
/// keys and their sessions are untouched.
pub(super) async fn credential_revoke(
    State(st): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult {
    let w = wa(&st)?;
    let who = super::auth::check_admin(&st, &headers)?;
    require_step_up(&st, &headers)?;
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad("missing id"))?
        .to_string();
    let _g = w.guard();
    let mut creds = load_creds(&st.store.state)?;
    let idx = creds
        .iter()
        .position(|c| c.id == id)
        .ok_or_else(|| bad("unknown credential"))?;
    // Last-admin protection: never remove the final route to Admin.
    if !creds[idx].disabled
        && creds[idx].role.allows(Role::Admin)
        && enabled_admin_count(&creds) <= 1
    {
        return Err(bad(
            "refusing to revoke the last enabled Admin credential — register another admin passkey first",
        ));
    }
    let removed = creds.remove(idx);
    st.record_admin(
        &who,
        garmr_audit::action::PASSKEY_REVOKE,
        "passkey",
        Some(&id),
        Some(&format!(
            "revoked '{}' for {} ({})",
            removed.label,
            removed.user,
            role_str(removed.role)
        )),
    )?;
    save_creds(&st.store.state, &creds)?;
    Ok(Json(
        serde_json::json!({"ok": true, "remaining": creds.len()}),
    ))
}

/// POST /auth/sessions/revoke-all — admin-gated, audited. Bumps the session epoch
/// so every outstanding session cookie (the caller's included) is invalidated at
/// once (the "log out everywhere" control). Machine bearer tokens are unaffected.
pub(super) async fn sessions_revoke_all(
    State(st): State<ApiState>,
    headers: HeaderMap,
) -> ApiResult {
    let sessions = st
        .sessions
        .as_ref()
        .ok_or((StatusCode::NOT_FOUND, "no browser login is enabled".into()))?;
    let who = super::auth::check_admin(&st, &headers)?;
    // Audit fail-closed BEFORE the bump so the invalidation is always recorded.
    st.record_admin(
        &who,
        garmr_audit::action::SESSION_REVOKE_ALL,
        "session",
        None,
        Some("invalidated all browser sessions (epoch bump)"),
    )?;
    let epoch = sessions.bump_epoch()?;
    Ok(Json(serde_json::json!({"ok": true, "epoch": epoch})))
}

// ---- small helpers ----

fn b64field(v: &serde_json::Value, key: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    let s = v
        .get(key)
        .and_then(|x| x.as_str())
        .ok_or_else(|| bad(format!("missing {key}")))?;
    B64.decode(s)
        .map_err(|_| bad(format!("{key}: invalid base64url")))
}

static LOGIN_HTML: &str = include_str!("login.html");

/// The compiled-in login page, for the CSP builder to hash its inline script.
pub(super) fn login_html() -> &'static str {
    LOGIN_HTML
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::api::testkit::{temp_state, TestKey};

    #[test]
    fn last_admin_protection_counts_only_enabled_admins() {
        let cred = |user: &str, role: Role, disabled: bool| StoredCred {
            id: user.into(),
            x: vec![],
            y: vec![],
            sign_count: 0,
            label: user.into(),
            created: 0,
            user: user.into(),
            role,
            last_used: None,
            disabled,
            sources: None,
        };
        let creds = vec![
            cred("a", Role::Admin, false),
            cred("b", Role::Admin, true), // disabled — does not count
            cred("c", Role::Analyst, false),
        ];
        assert_eq!(enabled_admin_count(&creds), 1, "only the one enabled admin");
    }

    #[test]
    fn stored_cred_is_backward_compatible() {
        // A pre-WS3 credential JSON (no user/role/last_used/disabled) must load as
        // the legacy operator/Admin identity so existing passkeys keep working.
        let old = serde_json::json!({
            "id": "abc", "x": [1], "y": [2], "sign_count": 3, "label": "old key", "created": 100
        });
        let c: StoredCred = serde_json::from_value(old).unwrap();
        assert_eq!(c.user, "operator");
        assert_eq!(c.role, Role::Admin);
        assert_eq!(c.last_used, None);
        assert!(!c.disabled);
    }

    #[test]
    fn normalize_user_validates_and_defaults() {
        assert_eq!(normalize_user("").unwrap(), "operator");
        assert_eq!(normalize_user("  Alice  ").unwrap(), "alice");
        assert_eq!(normalize_user("svc-01_a.b").unwrap(), "svc-01_a.b");
        assert!(normalize_user("bad|user").is_err()); // delimiter rejected
        assert!(normalize_user("space bar").is_err());
        assert!(normalize_user(&"x".repeat(65)).is_err());
    }

    const RP: &str = "pve.example.ts.net";

    #[test]
    fn a_challenge_belongs_to_one_ceremony_and_one_purpose() {
        let w = Webauthn::for_test(RP);
        let (id, ch) = w.new_challenge(Purpose::Login);
        assert!(w.challenge(&id, Purpose::Register).is_none());
        let (ticket, again) = w.challenge(&id, Purpose::Login).unwrap();
        assert_eq!(again, ch, "the server recomputes the challenge it issued");
        let (_, other) = w.new_challenge(Purpose::Login);
        assert_ne!(ch, other);
        assert!(w.spend(&ticket).is_ok());
        assert!(w.spend(&ticket).is_err(), "a replay");
    }

    #[test]
    fn a_registration_verifies_once_and_only_for_the_challenge_it_answers() {
        let w = Webauthn::for_test(RP);
        let state = temp_state();
        let key = TestKey::new();
        let opts = w.creation_options(&state, "alice", Purpose::Register);
        let body = key.attest(&opts, w.origin(), RP);
        // The same response, offered as an enrolment: another ceremony.
        assert!(w.verify_registration(&body, Purpose::Enrol).is_err());
        let reg = w
            .verify_registration(&body, Purpose::Register)
            .expect("a genuine registration");
        assert_eq!(
            StoredCred::new(reg, "alice".into(), Role::Viewer, "k".into()).id,
            key.id()
        );
        assert!(
            w.verify_registration(&body, Purpose::Register).is_err(),
            "the same response a second time"
        );
        // A response to some other challenge.
        let mut swapped = key.attest(&opts, w.origin(), RP);
        swapped["ceremony_id"] =
            w.creation_options(&state, "alice", Purpose::Register)["ceremony_id"].clone();
        assert!(w.verify_registration(&swapped, Purpose::Register).is_err());
    }

    #[test]
    fn a_truncated_attestation_is_an_error_and_not_a_panic() {
        // The flags claim attested data, but the buffer ends before its length
        // field. This used to index past the end, and an enrolment link puts the
        // parser within reach of someone who is not yet an admin.
        for len in [37usize, 53, 54] {
            let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
            auth.push(0x41);
            auth.resize(len, 0);
            let mut obj = Vec::new();
            let map = ciborium::value::Value::Map(vec![(
                ciborium::value::Value::Text("authData".into()),
                ciborium::value::Value::Bytes(auth),
            )]);
            ciborium::into_writer(&map, &mut obj).unwrap();
            assert!(parse_registration(&obj, RP).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn an_unreadable_key_list_is_never_overwritten() {
        // Reading it as empty would make the next registration replace every key.
        let state = temp_state();
        state.auth_put("passkeys", b"not json").unwrap();
        assert!(load_creds(&state).is_err());
        assert!(read_creds(&state).is_empty(), "and it lets nobody in");
    }

    #[test]
    fn a_data_scope_is_the_union_of_the_persons_enabled_keys() {
        let state = temp_state();
        let hr = TestKey::registered(&state, "alice", Role::Analyst);
        let infra = TestKey::registered(&state, "alice", Role::Analyst);
        assert!(data_scope_for(&state, "alice").is_unrestricted());
        let mut creds = load_creds(&state).unwrap();
        for c in &mut creds {
            c.sources = Some(vec![if c.id == hr.id() { "hr" } else { "infra" }.into()]);
        }
        save_creds(&state, &creds).unwrap();
        assert_eq!(
            data_scope_for(&state, "alice"),
            garmr_core::DataScope::Sources(vec!["hr".into(), "infra".into()])
        );
        infra.remove(&state);
        assert_eq!(
            data_scope_for(&state, "alice"),
            garmr_core::DataScope::Sources(vec!["hr".into()])
        );
        hr.remove(&state);
        assert_eq!(
            data_scope_for(&state, "alice"),
            garmr_core::DataScope::Sources(Vec::new()),
            "no key left: read nothing"
        );
    }

    #[test]
    fn a_spare_key_does_not_lift_its_owners_restriction() {
        let state = temp_state();
        TestKey::registered(&state, "anna", Role::Analyst);
        let mut creds = load_creds(&state).unwrap();
        creds[0].sources = Some(vec!["fw".into()]);
        save_creds(&state, &creds).unwrap();
        TestKey::registered(&state, "anna", Role::Analyst);
        TestKey::registered(&state, "bo", Role::Analyst);
        assert_eq!(
            data_scope_for(&state, "anna"),
            garmr_core::DataScope::Sources(vec!["fw".into()])
        );
        // Nobody else is affected.
        assert!(data_scope_for(&state, "bo").is_unrestricted());
    }

    fn fresh_throttle() -> FailedAuditThrottle {
        FailedAuditThrottle {
            last_durable: None,
            suppressed: 0,
        }
    }

    #[test]
    fn failed_login_audit_coalesces_to_one_durable_per_window() {
        // Issue #21: an anonymous flood of failed logins must NOT amplify into an
        // unbounded number of durable AUTH_LOGIN_FAILED ledger appends.
        let window = Duration::from_secs(60);
        let mut t = fresh_throttle();
        let t0 = Instant::now();

        // First failure in a fresh window → one durable write for one attempt.
        assert_eq!(t.observe(t0, window), Some(1));
        // A burst of 998 further failures inside the window → all tracing-only.
        for i in 1..999u64 {
            assert_eq!(
                t.observe(t0 + Duration::from_millis(i), window),
                None,
                "attempt {i} within the window must not write durably"
            );
        }
        // Once the window elapses, the next failure writes durably again and its
        // record accounts for every coalesced attempt (998 suppressed + itself).
        let n = t
            .observe(t0 + window + Duration::from_millis(1), window)
            .expect("durable write is due after the window elapses");
        assert_eq!(n, 999, "coalesced count folds in every suppressed failure");
        // Immediately throttled again.
        assert_eq!(
            t.observe(t0 + window + Duration::from_millis(2), window),
            None
        );
    }

    #[test]
    fn durable_failed_login_writes_are_bounded_by_time_not_attempts() {
        // Hammering the endpoint 10_000 times over ~10s (well inside one 60s
        // window after the first) yields exactly ONE durable write, not 10_000.
        let window = Duration::from_secs(60);
        let mut t = fresh_throttle();
        let start = Instant::now();
        let durable = (0..10_000u64)
            .filter(|&i| {
                t.observe(start + Duration::from_millis(i), window)
                    .is_some()
            })
            .count();
        assert_eq!(
            durable, 1,
            "durable writes must be bounded by elapsed windows, not attempt count"
        );
    }

    #[test]
    fn durable_failed_login_writes_scale_with_windows() {
        // Detection is preserved: a sustained brute-force run still lands a
        // durable record each window (secs 0, 60, 120 over 180 attempts → 3).
        let window = Duration::from_secs(60);
        let mut t = fresh_throttle();
        let start = Instant::now();
        let durable = (0..180u64)
            .filter(|&s| t.observe(start + Duration::from_secs(s), window).is_some())
            .count();
        assert_eq!(durable, 3, "one durable record per elapsed window");
    }

    #[test]
    fn zero_window_disables_coalescing() {
        // The env override `GARMR_FAILED_LOGIN_AUDIT_SECS=0` restores pre-#21
        // behaviour: every failure writes durably (each accounts for 1 attempt).
        let window = Duration::from_secs(0);
        let mut t = fresh_throttle();
        let start = Instant::now();
        for i in 0..5u64 {
            assert_eq!(
                t.observe(start + Duration::from_millis(i), window),
                Some(1),
                "with a zero window every attempt writes durably"
            );
        }
    }

    #[test]
    fn end_to_end_es256_assertion_verifies() {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use p256::elliptic_curve::sec1::ToSec1Point;
        // Deterministic P-256 "authenticator" key.
        let sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let pt = sk.verifying_key().as_affine().to_sec1_point(false);
        let (x, y) = (pt.x().unwrap().to_vec(), pt.y().unwrap().to_vec());

        let rp_id = "pve.example.ts.net";
        let origin = "https://pve.example.ts.net";
        let challenge = B64.encode([0xABu8; 32]);
        let client =
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}"}}"#);
        // authData = rpIdHash(32) | flags(UP) | count(0)
        let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth_data.push(0x01);
        auth_data.extend_from_slice(&5u32.to_be_bytes());
        let mut msg = auth_data.clone();
        msg.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let sig: Signature = sk.sign(&msg);

        // correct
        assert!(check_client_data(client.as_bytes(), "webauthn.get", &challenge, origin).is_ok());
        assert_eq!(check_auth_data(&auth_data, rp_id).unwrap().0, 5);
        assert!(verify_signature(
            &x,
            &y,
            &auth_data,
            client.as_bytes(),
            sig.to_der().as_bytes()
        ));
        // wrong origin / challenge / rp rejected
        assert!(check_client_data(
            client.as_bytes(),
            "webauthn.get",
            &challenge,
            "https://evil"
        )
        .is_err());
        assert!(check_client_data(client.as_bytes(), "webauthn.get", "AAA", origin).is_err());
        assert!(check_auth_data(&auth_data, "other.host").is_err());
        // tampered authData → signature fails
        let mut bad_auth = auth_data.clone();
        bad_auth[32] = 0x01; // (UP still) but flip a later byte
        bad_auth.extend_from_slice(b"x");
        assert!(!verify_signature(
            &x,
            &y,
            &bad_auth,
            client.as_bytes(),
            sig.to_der().as_bytes()
        ));
    }

    // -------------------------------------- through the whole API, end to end --

    use crate::api::testkit::{ledger_records, Server, Setup, ORIGIN};

    async fn passkey_server() -> Server {
        Server::start(Setup {
            passkeys: true,
            ..Default::default()
        })
        .await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn revoking_a_key_ends_its_session_although_its_owner_has_another() {
        // The lost laptop. Everyone is told to register two keys, and for everyone
        // who did, a revocation left the stolen key's session working for up to
        // twelve hours: the check asked whether the USER still had some key.
        let srv = passkey_server().await;
        let state = &srv.state.store.state;
        let lost = TestKey::registered(state, "henrik", Role::Admin);
        let kept = TestKey::registered(state, "henrik", Role::Admin);
        let (on_lost, on_kept) = (srv.login(&lost).await, srv.login(&kept).await);
        for c in [&on_lost, &on_kept] {
            assert_eq!(srv.get("/api/cases", &[("cookie", c)]).await.status, 200);
        }
        let r = srv
            .post(
                "/auth/passkey/credentials/revoke",
                &[("cookie", &on_kept), ("origin", ORIGIN)],
                &serde_json::json!({ "id": lost.id() }),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.text);
        let read = |c: String| {
            let srv = &srv;
            async move { srv.get("/api/cases", &[("cookie", &c)]).await.status }
        };
        assert_eq!(read(on_lost).await, 401);
        assert_eq!(read(on_kept).await, 200);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_racing_the_revocation_does_not_bring_the_key_back() {
        // A login saves the key list too, for the counter. If it could load the list
        // before a revocation and save it after, the revoked key would be back.
        let srv = std::sync::Arc::new(passkey_server().await);
        let state = &srv.state.store.state;
        let lost = TestKey::registered(state, "henrik", Role::Admin);
        let options = srv.get("/auth/passkey/login/start", &[]).await.json();
        let body = lost.assert(&options);
        let login = {
            // A revocation that is halfway: it has the list and has not saved yet.
            let _revoking = srv.state.webauthn.as_ref().unwrap().guard();
            let srv = srv.clone();
            let login =
                tokio::spawn(
                    async move { srv.post("/auth/passkey/login/finish", &[], &body).await },
                );
            std::thread::sleep(Duration::from_millis(300));
            lost.remove(state);
            login
        };
        let r = login.await.unwrap();
        assert_eq!(r.status, 400, "the login must have waited: {}", r.text);
        assert!(load_creds(state).unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_response_works_once() {
        let srv = passkey_server().await;
        let key = TestKey::registered(&srv.state.store.state, "henrik", Role::Admin);
        let options = srv.get("/auth/passkey/login/start", &[]).await.json();
        let body = key.assert(&options);
        let finish = "/auth/passkey/login/finish";
        assert_eq!(srv.post(finish, &[], &body).await.status, 200);
        let replay = srv.post(finish, &[], &body).await;
        assert_eq!(replay.status, 400, "{}", replay.text);
        assert!(replay.cookie("garmr_session").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_flood_of_started_logins_does_not_keep_anyone_out() {
        // Public endpoint. It used to refuse everyone while a fixed number of
        // challenges were outstanding, which a stranger could make permanent.
        let srv = passkey_server().await;
        let key = TestKey::registered(&srv.state.store.state, "henrik", Role::Admin);
        let mine = srv.get("/auth/passkey/login/start", &[]).await.json();
        for _ in 0..1_000 {
            let r = srv.get("/auth/passkey/login/start", &[]).await;
            assert_eq!(r.status, 200, "{}", r.text);
        }
        let r = srv
            .post("/auth/passkey/login/finish", &[], &key.assert(&mine))
            .await;
        assert_eq!(r.status, 200, "{}", r.text);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_real_logout_is_written_to_the_ledger() {
        // Each record is an fsync, and the endpoint is public. This is the one test
        // that logs out, so the count is its own although the ledger is shared.
        let srv = passkey_server().await;
        let key = TestKey::registered(&srv.state.store.state, "lena", Role::Viewer);
        let session = srv.login(&key).await;
        let logout = |headers: Vec<(&'static str, String)>| {
            let srv = &srv;
            async move {
                let h: Vec<_> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let r = srv.post("/auth/logout", &h, &serde_json::json!({})).await;
                assert_eq!(r.status, 200, "{}", r.text);
            }
        };
        let forged = "garmr_session=AAAA.AAAA".to_string();
        // A stranger can send any Origin they like; that is not what stops this.
        logout(vec![("origin", ORIGIN.into())]).await;
        logout(vec![("cookie", forged), ("origin", ORIGIN.into())]).await;
        assert!(ledger_records(&["auth.logout"]).is_empty());
        logout(vec![("cookie", session), ("origin", ORIGIN.into())]).await;
        assert_eq!(ledger_records(&["auth.logout"]).len(), 1);
        assert_eq!(ledger_records(&["auth.logout", "lena"]).len(), 1);
    }
}
