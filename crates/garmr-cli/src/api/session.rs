// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Browser sessions: the signed cookie, who it belongs to, and when it stops
//! counting.
//!
//! This is its own layer because two login methods share it. It used to live
//! inside the passkey module, which made single sign-on depend on the WebAuthn
//! variables it has no use for.
//!
//! A session records HOW it was earned ([`Via`]) inside the MAC, and that decides
//! what is checked on every request:
//!
//! - **Passkey**: the exact key that logged in must still be registered and
//!   enabled. Revoking a key therefore ends that key's sessions at once, and only
//!   those, also when the same person has a second key.
//! - **Federated** (SSO): garmr holds no credential for this person, so there is
//!   none to look up. Looking for one anyway is what used to lock every SSO user
//!   out right after a successful login.
//!
//! Role, user and data scope of a passkey session come from the store on every
//! request, never from the cookie, so narrowing a person takes effect on their
//! next request and not when a 12-hour cookie happens to expire.

use std::sync::{Arc, Mutex};

use axum::http::{header, HeaderMap, StatusCode};
use base64::Engine;
use garmr_core::{DataScope, Principal, Role};
use serde::{Deserialize, Serialize};

use super::{oops, passkey};

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;
const SESSION_COOKIE: &str = "garmr_session";
const SESSION_TTL_SECS: i64 = 12 * 3600;

/// Store key for the people who have logged in through the identity provider.
const FEDERATED_KEY: &str = "federated_users";
/// How long after their last login an SSO user is still offered as someone who can
/// be assigned a case. garmr is never told when a person leaves the identity
/// provider, so a name has to age out; the window is long enough to cover a leave.
const FEDERATED_LISTED_SECS: i64 = 90 * 86_400;

/// Names that already mean something in the audit trail. An identity provider lets
/// people choose display names, and one called `admin` would make the ledger say
/// the built-in administrator did what that person did.
const RESERVED_NAMES: &[&str] = &[
    "admin",
    "api",
    "cli",
    "executor",
    "human",
    "local",
    "operator",
    "serve",
    "system",
    "unauthenticated",
    "unknown",
];

/// How a session was earned.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(super) enum Via {
    /// A passkey assertion; `key` is [`passkey::key_ref`] of the credential used.
    Passkey { key: String },
    /// A login at the identity provider; `id` is [`federated_id`].
    Federated { id: String },
}

/// What the cookie carries, as JSON under a keyed MAC. JSON rather than a
/// delimited string because a federated name is chosen outside garmr: no character
/// in it may be able to move a field boundary.
#[derive(Serialize, Deserialize)]
struct Claims {
    user: String,
    role: Role,
    exp: i64,
    /// Unix time of the interactive login that minted this session.
    auth_time: i64,
    /// Whether that login was user-verified (PIN/biometric), for step-up.
    uv: bool,
    epoch: u64,
    via: Via,
}

/// An authenticated browser session.
#[derive(Debug, Clone)]
pub(super) struct Session {
    pub user: String,
    pub role: Role,
    pub via: Via,
    pub auth_time: i64,
    pub uv: bool,
}

impl Session {
    pub(super) fn principal(&self) -> Principal {
        Principal {
            user: self.user.clone(),
            role: self.role,
        }
    }

    /// The login method, as the audit trail and `/auth/status` name it.
    pub(super) fn method(&self) -> &'static str {
        match self.via {
            Via::Passkey { .. } => "passkey",
            Via::Federated { .. } => "oidc",
        }
    }
}

/// Someone who has logged in through the identity provider, remembered so that
/// they can be assigned a case, and so that their name stays theirs.
#[derive(Serialize, Deserialize, Clone)]
struct FederatedUser {
    id: String,
    /// The name this person goes by in garmr. See [`claim_name`].
    user: String,
    role: Role,
    last_login: i64,
}

/// The session layer. Present whenever some browser login is configured.
pub(super) struct Sessions {
    key: [u8; 32],
    state: garmr_store::StateStore,
    /// Which login methods are configured NOW. Switching one off ends its sessions:
    /// an operator who removes SSO does not expect its cookies to work until
    /// tonight.
    passkey: bool,
    federated: bool,
    /// Serializes the load-change-save of the federated user list.
    lock: Mutex<()>,
}

impl Sessions {
    /// `None` when no browser login is configured. A store that cannot supply the
    /// MAC key is an ERROR and not `None`: `None` reads as "no login configured",
    /// which is how a disk fault would turn a closed console into an open one.
    pub(super) fn new(
        state: &garmr_store::StateStore,
        passkey: bool,
        federated: bool,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        if !passkey && !federated {
            return Ok(None);
        }
        let key = state
            .auth_get_or_init("session_key", || rand32().to_vec())
            .map_err(|e| anyhow::anyhow!("loading the session key: {e}"))?
            .try_into()
            .map_err(|v: Vec<u8>| {
                anyhow::anyhow!("session_key has the wrong length: {} (want 32)", v.len())
            })?;
        Ok(Some(Arc::new(Self {
            key,
            state: state.clone(),
            passkey,
            federated,
            lock: Mutex::new(()),
        })))
    }

    /// The current session epoch. Every session embeds the epoch it was minted in;
    /// bumping it (log-out-all) invalidates every outstanding cookie at once.
    /// Missing/garbage → 0 (the initial epoch). A read error also yields 0 so a
    /// transient store hiccup does not log everyone out (the MAC + expiry already
    /// bound a cookie's validity).
    fn current_epoch(&self) -> u64 {
        self.state
            .auth_get("session_epoch")
            .ok()
            .flatten()
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0)
    }

    /// Increment the session epoch → every existing session cookie is now invalid.
    pub(super) fn bump_epoch(&self) -> Result<u64, (StatusCode, String)> {
        let next = self.current_epoch().wrapping_add(1);
        self.state
            .auth_put("session_epoch", &next.to_le_bytes())
            .map_err(oops)?;
        Ok(next)
    }

    fn mint(&self, user: &str, role: Role, uv: bool, via: Via) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = Claims {
            user: user.to_string(),
            role,
            exp: now + SESSION_TTL_SECS,
            auth_time: now,
            uv,
            epoch: self.current_epoch(),
            via,
        };
        self.seal(&claims)
    }

    fn seal(&self, claims: &Claims) -> String {
        let payload = serde_json::to_vec(claims).expect("session claims always serialize");
        let mac = blake3::keyed_hash(&self.key, &payload);
        format!("{}.{}", B64.encode(&payload), B64.encode(mac.as_bytes()))
    }

    /// A session for the passkey that just produced a valid assertion.
    pub(super) fn mint_passkey(&self, key_ref: &str, user: &str, role: Role, uv: bool) -> String {
        self.mint(
            user,
            role,
            uv,
            Via::Passkey {
                key: key_ref.to_string(),
            },
        )
    }

    /// Record an SSO login and mint its session → (the name they go by here, the
    /// cookie value).
    ///
    /// `uv = false` deliberately: user verification is a property of the local
    /// authenticator ceremony. The identity provider may well have enforced MFA,
    /// but garmr did not observe it, and claiming an assurance it cannot see is how
    /// a step-up gate becomes decorative. Step-up therefore stays passkey-only.
    ///
    /// `local_names` are the identities garmr itself holds credentials for.
    pub(super) fn login_federated(
        &self,
        issuer: &str,
        login: &garmr_core::oidc::OidcLogin,
        local_names: &[String],
    ) -> Result<(String, String), (StatusCode, String)> {
        let id = federated_id(issuer, &login.subject);
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut users = self.load_federated().map_err(oops)?;
        let user = claim_name(&id, &clean_name(&login.display), &users, local_names);
        users.retain(|u| u.id != id);
        users.push(FederatedUser {
            id: id.clone(),
            user: user.clone(),
            role: login.role,
            last_login: chrono::Utc::now().timestamp(),
        });
        let bytes = serde_json::to_vec(&users).map_err(oops)?;
        self.state.auth_put(FEDERATED_KEY, &bytes).map_err(oops)?;
        let cookie = self.mint(&user, login.role, false, Via::Federated { id });
        Ok((user, cookie))
    }

    fn load_federated(&self) -> garmr_core::Result<Vec<FederatedUser>> {
        match self.state.auth_get(FEDERATED_KEY)? {
            None => Ok(Vec::new()),
            Some(b) => serde_json::from_slice(&b).map_err(garmr_core::Error::store),
        }
    }

    /// The SSO users who can be assigned work: everyone who logged in recently, at
    /// the role that login gave them.
    pub(super) fn federated_principals(&self) -> Vec<Principal> {
        if !self.federated {
            return Vec::new();
        }
        let since = chrono::Utc::now().timestamp() - FEDERATED_LISTED_SECS;
        self.load_federated()
            .unwrap_or_default()
            .into_iter()
            .filter(|u| u.last_login >= since)
            .map(|u| Principal {
                user: u.user,
                role: u.role,
            })
            .collect()
    }

    /// Check a session cookie: MAC (constant time), expiry, epoch, and that the
    /// login method and the key behind it still stand.
    ///
    /// Every authorization path goes through here, so each of those revocations
    /// holds everywhere without any call site having to remember it.
    pub(super) fn verify(&self, cookie: &str) -> Option<Session> {
        let (payload, mac) = cookie.split_once('.')?;
        let payload = B64.decode(payload).ok()?;
        let mac: [u8; 32] = B64.decode(mac).ok()?.try_into().ok()?;
        if blake3::Hash::from_bytes(mac) != blake3::keyed_hash(&self.key, &payload) {
            return None;
        }
        let c: Claims = serde_json::from_slice(&payload).ok()?;
        if c.exp <= chrono::Utc::now().timestamp() || c.epoch != self.current_epoch() {
            return None;
        }
        let (user, role) = match &c.via {
            Via::Passkey { key } => {
                if !self.passkey {
                    return None;
                }
                // The key itself must still be there. Asking only whether the USER
                // still has some key let a stolen key's session outlive its
                // revocation for anyone who had registered a spare, which is what
                // the documentation tells everyone to do.
                let holder = passkey::enabled_holder(&self.state, key)?;
                if holder.user != c.user {
                    return None;
                }
                (holder.user, holder.role)
            }
            Via::Federated { .. } => {
                if !self.federated {
                    return None;
                }
                (c.user, c.role)
            }
        };
        Some(Session {
            user,
            role,
            via: c.via,
            auth_time: c.auth_time,
            uv: c.uv,
        })
    }

    /// Which sources this session may read.
    ///
    /// Decided by how the session was earned and not by looking its name up among
    /// the passkeys: an SSO user has none, and an empty answer there means "a
    /// revoked identity", which reads nothing. Federated users read everything
    /// within their role, the same as a passkey with no `sources` list.
    pub(super) fn data_scope(&self, s: &Session) -> DataScope {
        match s.via {
            Via::Passkey { .. } => passkey::data_scope_for(&self.state, &s.user),
            Via::Federated { .. } => DataScope::Unrestricted,
        }
    }
}

/// Stable id for a person at an identity provider. `sub` is the only claim that is
/// never reassigned, and it is only unique per issuer.
fn federated_id(issuer: &str, subject: &str) -> String {
    let h = blake3::hash(format!("{issuer}\n{subject}").as_bytes());
    h.to_hex()[..32].to_string()
}

/// A display name fit for the audit trail, a case history and a picker: lowercase
/// (identity providers vary the case of the same address between logins), and
/// nothing but letters, digits and the punctuation of an e-mail address.
fn clean_name(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+') {
                c
            } else {
                '-'
            }
        })
        .take(128)
        .collect()
}

/// The name a federated person goes by in garmr.
///
/// Everything garmr records is by name: who owns a case, who approved an action.
/// So a name must not pass from one person to another, which an identity provider
/// does allow (an address freed by someone leaving is handed out again, and some
/// let people edit their own). A name held by a local identity or by another
/// subject therefore gets a suffix from the person's own id, and the name given at
/// the first login is kept, also if the provider renames the person later: their
/// cases and approvals are filed under it.
fn claim_name(id: &str, display: &str, users: &[FederatedUser], local_names: &[String]) -> String {
    if let Some(me) = users.iter().find(|u| u.id == id) {
        return me.user.clone();
    }
    let taken = display.is_empty()
        || RESERVED_NAMES.contains(&display)
        || local_names.iter().any(|n| n.to_lowercase() == display)
        || users.iter().any(|u| u.user == display);
    if taken {
        format!("{display}~{}", &id[..8])
    } else {
        display.to_string()
    }
}

/// 32 cryptographically random bytes (two v4 UUIDs, each CSPRNG-backed).
pub(super) fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

/// The value of cookie `name`. HTTP/2 lets a client send each cookie in a header of
/// its own, so all of them are looked at.
pub(super) fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

/// Extract the `garmr_session` cookie value from the Cookie header.
pub(super) fn session_cookie(headers: &HeaderMap) -> Option<String> {
    cookie(headers, SESSION_COOKIE)
}

/// The Set-Cookie value that starts a session.
pub(super) fn session_set_cookie(value: &str) -> String {
    session_cookie_str(value, SESSION_TTL_SECS)
}

pub(super) fn session_cookie_str(value: &str, max_age: i64) -> String {
    format!(
        "{SESSION_COOKIE}={value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testkit::{temp_state, TestKey};
    use garmr_core::oidc::OidcLogin;

    fn sessions(state: &garmr_store::StateStore) -> Arc<Sessions> {
        Sessions::new(state, true, true).unwrap().unwrap()
    }

    fn login(subject: &str, display: &str, role: Role) -> OidcLogin {
        OidcLogin {
            subject: subject.into(),
            display: display.into(),
            role,
        }
    }

    #[test]
    fn session_cookie_carries_all_hardening_flags() {
        // Regression pin (Phase 14 c3): a future edit must not silently drop a
        // flag. HttpOnly (no JS access), Secure (HTTPS only), SameSite=Strict (the
        // primary CSRF defense) must all be present — on both a live session and
        // the max_age=0 logout clear.
        let live = session_cookie_str("tok", SESSION_TTL_SECS);
        let cleared = session_cookie_str("", 0);
        for c in [&live, &cleared] {
            assert!(c.contains("HttpOnly"), "missing HttpOnly in {c}");
            assert!(c.contains("Secure"), "missing Secure in {c}");
            assert!(
                c.contains("SameSite=Strict"),
                "missing SameSite=Strict in {c}"
            );
            assert!(c.contains("Path=/"), "missing Path=/ in {c}");
        }
        assert!(cleared.contains("Max-Age=0"));
    }

    #[test]
    fn a_cookie_is_found_whichever_header_it_came_in() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "theme=dark; garmr_session=abc".parse().unwrap(),
        );
        h.append(header::COOKIE, "__Host-garmr_sso=xyz".parse().unwrap());
        assert_eq!(session_cookie(&h).as_deref(), Some("abc"));
        assert_eq!(cookie(&h, "__Host-garmr_sso").as_deref(), Some("xyz"));
        assert_eq!(cookie(&h, "garmr_sso"), None, "the whole name, or nothing");
    }

    #[test]
    fn a_session_round_trips_and_a_tampered_one_does_not() {
        let state = temp_state();
        let key = TestKey::registered(&state, "operator", Role::Admin);
        let s = sessions(&state);
        let c = s.mint_passkey(&key.key_ref(), "operator", Role::Admin, true);
        let got = s.verify(&c).expect("valid");
        assert_eq!((got.user.as_str(), got.role), ("operator", Role::Admin));
        assert!(got.uv && got.auth_time > 0);
        let (p, m) = c.split_once('.').unwrap();
        assert!(s.verify(&format!("{p}x.{m}")).is_none(), "altered payload");
        let other = Sessions {
            key: [9u8; 32],
            state: state.clone(),
            passkey: true,
            federated: true,
            lock: Mutex::new(()),
        };
        assert!(other.verify(&c).is_none(), "another install's key");
    }

    #[test]
    fn an_expired_session_is_refused() {
        let state = temp_state();
        let s = sessions(&state);
        let claims = |exp| Claims {
            user: "anna".into(),
            role: Role::Viewer,
            exp,
            auth_time: 0,
            uv: false,
            epoch: 0,
            via: Via::Federated { id: "x".into() },
        };
        let now = chrono::Utc::now().timestamp();
        assert!(s.verify(&s.seal(&claims(now + 60))).is_some());
        assert!(s.verify(&s.seal(&claims(now - 1))).is_none());
    }

    #[test]
    fn a_session_signed_in_the_old_format_is_refused_not_misread() {
        // Before this format the payload was `user|role|exp|…`, MACed with the same
        // key. It says nothing about which key logged in, so it cannot be honoured.
        let state = temp_state();
        let s = sessions(&state);
        let payload = format!("operator|admin|{}|0|1|0", i64::MAX);
        let mac = blake3::keyed_hash(&s.key, payload.as_bytes());
        let old = format!("{}.{}", B64.encode(payload), B64.encode(mac.as_bytes()));
        assert!(s.verify(&old).is_none());
    }

    #[test]
    fn logging_everyone_out_ends_both_kinds_of_session() {
        let state = temp_state();
        let key = TestKey::registered(&state, "operator", Role::Admin);
        let s = sessions(&state);
        let pk = s.mint_passkey(&key.key_ref(), "operator", Role::Admin, true);
        let (_, sso) = s
            .login_federated("https://idp", &login("u1", "anna", Role::Analyst), &[])
            .unwrap();
        assert!(s.verify(&pk).is_some() && s.verify(&sso).is_some());
        s.bump_epoch().unwrap();
        assert!(s.verify(&pk).is_none() && s.verify(&sso).is_none());
    }

    #[test]
    fn revoking_a_key_ends_its_sessions_and_leaves_the_persons_other_key_alone() {
        // The gap: a session stayed valid as long as its USER had any active key,
        // so revoking a stolen key did nothing for someone with a spare.
        let state = temp_state();
        let stolen = TestKey::registered(&state, "alice", Role::Admin);
        let spare = TestKey::registered(&state, "alice", Role::Admin);
        let s = sessions(&state);
        let on_stolen = s.mint_passkey(&stolen.key_ref(), "alice", Role::Admin, true);
        let on_spare = s.mint_passkey(&spare.key_ref(), "alice", Role::Admin, true);
        stolen.remove(&state);
        assert!(s.verify(&on_stolen).is_none(), "the revoked key's session");
        assert!(s.verify(&on_spare).is_some(), "the other key's session");
    }

    #[test]
    fn a_role_change_in_the_store_beats_the_role_in_the_cookie() {
        let state = temp_state();
        let key = TestKey::registered(&state, "alice", Role::Analyst);
        let s = sessions(&state);
        let c = s.mint_passkey(&key.key_ref(), "alice", Role::Admin, true);
        assert_eq!(s.verify(&c).unwrap().role, Role::Analyst);
    }

    #[test]
    fn a_federated_session_reads_everything_and_a_revoked_passkey_user_nothing() {
        // The lock-out: the scope was looked up by name among the passkeys, and an
        // SSO user has none, so a successful login was followed by 403 everywhere.
        let state = temp_state();
        let s = sessions(&state);
        let (_, c) = s
            .login_federated("https://idp", &login("u1", "anna", Role::Analyst), &[])
            .unwrap();
        let anna = s.verify(&c).expect("a federated session stands on its own");
        assert!(s.data_scope(&anna).is_unrestricted());

        // The rule that lookup existed for still holds: no key left, nothing read.
        let revoked = Session {
            user: "bob".into(),
            role: Role::Analyst,
            via: Via::Passkey { key: "gone".into() },
            auth_time: 0,
            uv: true,
        };
        assert_eq!(s.data_scope(&revoked), DataScope::Sources(Vec::new()));
    }

    #[test]
    fn switching_a_login_method_off_ends_its_sessions() {
        let state = temp_state();
        let key = TestKey::registered(&state, "alice", Role::Admin);
        let both = sessions(&state);
        let pk = both.mint_passkey(&key.key_ref(), "alice", Role::Admin, true);
        let (_, sso) = both
            .login_federated("https://idp", &login("u1", "anna", Role::Admin), &[])
            .unwrap();
        let no_sso = Sessions::new(&state, true, false).unwrap().unwrap();
        assert!(no_sso.verify(&sso).is_none() && no_sso.verify(&pk).is_some());
        let no_passkey = Sessions::new(&state, false, true).unwrap().unwrap();
        assert!(no_passkey.verify(&pk).is_none() && no_passkey.verify(&sso).is_some());
        assert!(Sessions::new(&state, false, false).unwrap().is_none());
    }

    #[test]
    fn a_federated_name_cannot_rewrite_the_session_it_is_in() {
        // The old payload was `user|role|…`, split on `|`, and this name is chosen
        // at the identity provider.
        let state = temp_state();
        let s = sessions(&state);
        let hostile = "eve|admin|99999999999|1|1|0";
        let (name, c) = s
            .login_federated("https://idp", &login("u1", hostile, Role::Viewer), &[])
            .unwrap();
        assert_eq!(s.verify(&c).unwrap().role, Role::Viewer);
        assert!(!name.contains('|'), "{name}");
    }

    #[test]
    fn a_federated_user_never_takes_over_a_name_someone_else_holds() {
        let state = temp_state();
        let s = sessions(&state);
        let local = vec!["Henrik".to_string()];
        let name = |sub: &str, display: &str| {
            s.login_federated("https://idp", &login(sub, display, Role::Viewer), &local)
                .unwrap()
                .0
        };
        assert_eq!(name("u1", "Anna@Example.com"), "anna@example.com");
        // Same person, different case from the provider: still the same name.
        assert_eq!(name("u1", "anna@example.com"), "anna@example.com");
        // The address is handed to a new hire: a different subject, so a new name,
        // and Anna's cases stay Anna's.
        let second = name("u2", "anna@example.com");
        assert!(second.starts_with("anna@example.com~"), "{second}");
        assert_eq!(name("u2", "anna@example.com"), second, "and it is stable");
        // Anna is renamed at the provider: still the name her cases are filed under,
        // and the freed address still does not pass to the next person.
        assert_eq!(name("u1", "anna.berg@example.com"), "anna@example.com");
        assert!(name("u6", "anna@example.com").starts_with("anna@example.com~"));
        // A local passkey or token identity, and a name the ledger already uses.
        assert!(name("u3", "henrik").starts_with("henrik~"));
        assert!(name("u4", "admin").starts_with("admin~"));
        // An empty name still identifies someone.
        assert!(name("u5", " ").len() > 4);
    }

    #[test]
    fn federated_users_are_listed_once_at_their_latest_role() {
        let state = temp_state();
        let s = sessions(&state);
        for role in [Role::Viewer, Role::Analyst] {
            s.login_federated("https://idp", &login("u1", "anna", role), &[])
                .unwrap();
        }
        let listed = s.federated_principals();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (listed[0].user.as_str(), listed[0].role),
            ("anna", Role::Analyst)
        );
        // With SSO switched off nobody can log in that way, so nobody is offered.
        let off = Sessions::new(&state, true, false).unwrap().unwrap();
        assert!(off.federated_principals().is_empty());
    }
}
