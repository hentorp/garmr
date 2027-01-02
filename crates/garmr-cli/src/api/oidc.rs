// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! ID-token verification: parse a compact JWS, verify its signature against the
//! IdP's published key, then hand the claims to [`garmr_core::oidc`] for the
//! policy decisions.
//!
//! The split is deliberate. This module answers "did the IdP really sign this,
//! unmodified?" — a cryptographic question with a yes/no answer. Everything
//! about *who the token is for* and *what it grants* lives in the pure core,
//! where it is testable without keys.
//!
//! # Algorithms
//!
//! **RS256 and ES256.** RS256 is not optional: it is the one algorithm OpenID
//! Connect requires every provider to support, the default nearly everywhere, and
//! the only one Microsoft Entra ID signs ID tokens with. ES256 is there for the
//! providers that can be set to it (Keycloak, for one). ES256 uses the `p256` the
//! passkey login already carries; RS256 uses `ring`, which is already in the tree
//! under rustls. Not the `rsa` crate: RUSTSEC-2023-0071 is a timing leak in it
//! with no fixed release. Everything else is REFUSED rather than waved through.
//!
//! # The attacks this refuses by construction
//!
//! - `alg: none` — a token with no signature at all. Historically the single
//!   most common JWT vulnerability.
//! - **Algorithm confusion** — the header is attacker-controlled, so it can
//!   never select the verification method. The type of the PUBLISHED key decides
//!   the primitive, and a header that names another algorithm is refused. That is
//!   what stops a token "signed" with HS256 under the provider's public RSA key.
//! - **A key too small to trust**: an RSA modulus under 2048 bits is never used.
//! - **Tampering** — the signature covers `header.payload` exactly as
//!   transmitted, so re-encoding differences cannot be exploited.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use garmr_core::oidc::IdTokenClaims;

use super::ticket::{Purpose, Ticket, TicketOffice};

/// Why a token could not be verified. Separate from
/// [`garmr_core::oidc::Refusal`]: this is "the token is not authentic", which an
/// operator must be able to distinguish from "the token is authentic but not
/// for you".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum VerifyError {
    Malformed(&'static str),
    UnsupportedAlg(String),
    /// The header names one algorithm and the published key is for another.
    AlgMismatch {
        header: String,
        key: &'static str,
    },
    BadSignature,
    UnknownKey(String),
    Claims(String),
    /// The IdP's own metadata or response is unusable — distinct from a bad
    /// token, because the fix is a configuration change, not a re-login.
    Discovery(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Malformed(w) => write!(f, "malformed ID token: {w}"),
            VerifyError::UnsupportedAlg(a) => write!(
                f,
                "unsupported ID-token algorithm {a:?} — garmr verifies RS256 and ES256; \
                 configure one of them for this client at the IdP"
            ),
            VerifyError::AlgMismatch { header, key } => write!(
                f,
                "the ID token says it is signed with {header:?}, but the published key is for {key}"
            ),
            VerifyError::BadSignature => write!(f, "ID-token signature does not verify"),
            VerifyError::UnknownKey(kid) => {
                write!(f, "no published key matches the token's kid {kid:?}")
            }
            VerifyError::Claims(e) => write!(f, "malformed ID-token claims: {e}"),
            VerifyError::Discovery(e) => write!(f, "{e}"),
        }
    }
}

/// The smallest RSA modulus garmr will verify with. NIST and every browser retired
/// 1024-bit keys; a provider still publishing one is a finding, not something to
/// accommodate.
const MIN_RSA_BITS: usize = 2048;

/// The key material, and with it the one algorithm the key may be used for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyMaterial {
    /// P-256 public point coordinates, 32 bytes each. ES256.
    P256 { x: Vec<u8>, y: Vec<u8> },
    /// Modulus and public exponent, big-endian without leading zeros. RS256.
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

/// One verification key from the IdP's JWKS.
#[derive(Debug, Clone)]
pub(super) struct Jwk {
    pub kid: String,
    material: KeyMaterial,
}

impl Jwk {
    /// `None` unless both coordinates are exactly 32 bytes. Padding a short one
    /// would produce a DIFFERENT point, so reject rather than repair.
    fn p256(kid: String, x: Vec<u8>, y: Vec<u8>) -> Option<Self> {
        (x.len() == 32 && y.len() == 32).then_some(Self {
            kid,
            material: KeyMaterial::P256 { x, y },
        })
    }

    /// `None` when the modulus is under [`MIN_RSA_BITS`]. Counted in bits here
    /// because `ring` rounds the length up to whole bytes.
    fn rsa(kid: String, n: Vec<u8>, e: Vec<u8>) -> Option<Self> {
        // Some providers prefix the modulus with a zero byte (the DER habit).
        let strip = |v: Vec<u8>| -> Vec<u8> { v.into_iter().skip_while(|b| *b == 0).collect() };
        let (n, e) = (strip(n), strip(e));
        let bits = n.len() * 8 - n.first()?.leading_zeros() as usize;
        (bits >= MIN_RSA_BITS && !e.is_empty()).then_some(Self {
            kid,
            material: KeyMaterial::Rsa { n, e },
        })
    }

    fn alg(&self) -> &'static str {
        match self.material {
            KeyMaterial::P256 { .. } => "ES256",
            KeyMaterial::Rsa { .. } => "RS256",
        }
    }

    /// Verify `sig` over `signed` with this key's own algorithm.
    fn verify(&self, signed: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
        match &self.material {
            KeyMaterial::P256 { x, y } => {
                use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(0x04); // uncompressed point
                sec1.extend_from_slice(x);
                sec1.extend_from_slice(y);
                let vk = VerifyingKey::from_sec1_bytes(&sec1)
                    .map_err(|_| VerifyError::Malformed("IdP key is not a valid P-256 point"))?;
                // JWS ES256 is the raw 64-byte (r‖s) form, not DER.
                let sig = Signature::from_slice(sig)
                    .map_err(|_| VerifyError::Malformed("bad signature encoding"))?;
                vk.verify(signed, &sig)
                    .map_err(|_| VerifyError::BadSignature)
            }
            KeyMaterial::Rsa { n, e } => ring::signature::RsaPublicKeyComponents { n, e }
                .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, signed, sig)
                .map_err(|_| VerifyError::BadSignature),
        }
    }
}

#[derive(serde::Deserialize)]
struct JoseHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

fn b64(part: &str) -> Result<Vec<u8>, VerifyError> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| VerifyError::Malformed("not base64url"))
}

/// Verify a compact JWS and return its claims.
///
/// `keys` is the IdP's published key set. The token's `kid` selects one; a token
/// without `kid` is accepted only when the IdP publishes exactly one key it could
/// have been signed with, since otherwise "try them all" would let a compromised
/// key of any age validate tokens forever. `groups_claim` names the claim that
/// carries group membership.
pub(super) fn verify(
    token: &str,
    keys: &[Jwk],
    groups_claim: &str,
) -> Result<IdTokenClaims, VerifyError> {
    let mut parts = token.split('.');
    let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err(VerifyError::Malformed("expected three dot-separated parts")),
    };

    let header: JoseHeader =
        serde_json::from_slice(&b64(h)?).map_err(|_| VerifyError::Malformed("bad header JSON"))?;
    // The header is attacker-controlled, so it may narrow but never SELECT the
    // verification method. Anything outside the allowlist — `none` and the HMAC
    // family above all — is refused before a key is even looked up.
    if !matches!(header.alg.as_str(), "RS256" | "ES256") {
        return Err(VerifyError::UnsupportedAlg(header.alg));
    }

    let mut usable = keys.iter().filter(|k| k.alg() == header.alg);
    let key = match &header.kid {
        Some(kid) => match usable.find(|k| &k.kid == kid) {
            Some(k) => k,
            None => {
                return Err(match keys.iter().find(|k| &k.kid == kid) {
                    Some(k) => VerifyError::AlgMismatch {
                        header: header.alg,
                        key: k.alg(),
                    },
                    None => VerifyError::UnknownKey(kid.clone()),
                })
            }
        },
        // No kid: only unambiguous when one published key fits. Trying every key
        // would mean a key retired years ago still validates tokens.
        None => match (usable.next(), usable.next()) {
            (Some(only), None) => only,
            _ => {
                return Err(VerifyError::Malformed(
                    "token has no kid and the IdP publishes more than one key",
                ))
            }
        },
    };

    // Verify the bytes EXACTLY as transmitted: re-encoding the header or payload
    // before verifying would let two different strings share a signature, which is
    // the whole family of encoding-confusion bugs.
    key.verify(format!("{h}.{p}").as_bytes(), &b64(s)?)?;

    parse_claims(&b64(p)?, groups_claim)
}

/// Decode the payload into [`IdTokenClaims`], normalising the two shapes real
/// IdPs use for a list (a string, or an array of strings).
fn parse_claims(raw: &[u8], groups_claim: &str) -> Result<IdTokenClaims, VerifyError> {
    let v: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| VerifyError::Claims(e.to_string()))?;
    let list_at = |k: &str| match v.get(k) {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    let str_at = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let i64_at = |k: &str| v.get(k).and_then(serde_json::Value::as_i64);
    Ok(IdTokenClaims {
        iss: str_at("iss").unwrap_or_default(),
        sub: str_at("sub").unwrap_or_default(),
        aud: list_at("aud"),
        exp: i64_at("exp").unwrap_or(0),
        iat: i64_at("iat").unwrap_or(0),
        nbf: i64_at("nbf"),
        nonce: str_at("nonce"),
        email: str_at("email"),
        preferred_username: str_at("preferred_username"),
        // The CONFIGURED claim. Entra puts app roles in `roles` and only object
        // ids in `groups`, so reading a fixed `groups` made the setting for it a
        // setting that did nothing.
        groups: list_at(groups_claim),
    })
}

// ---------------------------------------------------------------- PKCE ------

/// The PKCE challenge (RFC 7636, S256) for a verifier: unpadded
/// base64url(SHA-256(verifier)).
///
/// PKCE is what stops an intercepted authorization CODE from being redeemed by
/// anyone else: the token exchange must present the verifier whose hash the
/// authorization request already committed to. Without it a code leaked through
/// a redirect, a proxy log or browser history is enough to obtain a session —
/// which is not a failure mode a SIEM can carry.
///
/// `plain` is deliberately not implemented. RFC 7636 permits it, but it makes
/// the challenge EQUAL to the verifier, so anyone who observes the
/// authorization request can redeem the code and the protection becomes
/// decorative. An unsupported mode is better than a hollow one.
pub(super) fn s256_challenge(verifier: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

// ---------------------------------------------------------------- JWKS ------

/// Parse an IdP's JWKS document into the keys this build can verify with: RSA
/// (RS256) and EC P-256 (ES256).
///
/// Everything else is SKIPPED, not fatal: an IdP commonly publishes several key
/// types side by side, and failing the whole document because one entry is
/// unsupported would break a deployment whose usable key is right there. An
/// EMPTY result is the caller's signal that this IdP publishes nothing garmr can
/// verify — a configuration problem worth naming, and distinct from a malformed
/// document, which is a different fault.
pub(super) fn parse_jwks(body: &[u8]) -> Result<Vec<Jwk>, VerifyError> {
    use base64::Engine;
    let doc: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| VerifyError::Claims(e.to_string()))?;
    let keys = doc
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or(VerifyError::Malformed("JWKS has no keys array"))?;
    let dec = |v: Option<&serde_json::Value>| -> Option<Vec<u8>> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(v?.as_str()?)
            .ok()
    };
    let mut out = Vec::new();
    for k in keys {
        let field = |name: &str| k.get(name).and_then(|v| v.as_str());
        // SIGNING keys only. `use: "enc"` is an encryption key and must never
        // verify a signature, however well its type matches.
        if field("use").is_some_and(|u| u != "sig") {
            continue;
        }
        let kid = field("kid").unwrap_or_default().to_string();
        let key = match field("kty") {
            Some("EC") if field("crv") == Some("P-256") => match (dec(k.get("x")), dec(k.get("y")))
            {
                (Some(x), Some(y)) => Jwk::p256(kid, x, y),
                _ => None,
            },
            Some("RSA") => match (dec(k.get("n")), dec(k.get("e"))) {
                (Some(n), Some(e)) => {
                    let key = Jwk::rsa(kid, n, e);
                    if key.is_none() {
                        tracing::warn!(
                            kid = field("kid").unwrap_or_default(),
                            "OIDC: ignoring an RSA key under {MIN_RSA_BITS} bits"
                        );
                    }
                    key
                }
                _ => None,
            },
            _ => None,
        };
        // A key that declares its algorithm is only good for that one: an RSA key
        // published for PS256 or for encryption must not verify RS256.
        out.extend(key.filter(|key| field("alg").is_none_or(|a| a == key.alg())));
    }
    Ok(out)
}

// ----------------------------------------------------------- discovery ------

/// The endpoints garmr needs from an IdP's discovery document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// The scopes the IdP says it knows, when it says.
    pub scopes_supported: Option<Vec<String>>,
}

/// The scopes to request.
///
/// `groups` is asked for only where the IdP has it. It is not a standard scope:
/// Keycloak and Dex may offer it, while Entra (which announces exactly `openid`,
/// `profile`, `email` and `offline_access`) answers an unknown scope with an error
/// page before the user can even log in.
fn requested_scopes(d: &Discovery) -> &'static str {
    match &d.scopes_supported {
        Some(s) if !s.iter().any(|s| s == "groups") => "openid profile email",
        _ => "openid profile email groups",
    }
}

/// Parse `/.well-known/openid-configuration`, refusing a document that does not
/// belong to the issuer we asked about.
///
/// Two checks, and both are load-bearing:
///
/// - **The document's own `issuer` must equal the configured one.** OIDC
///   Discovery requires this precisely because a mismatch means the response
///   came from somewhere else, and every downstream `iss` check would then be
///   comparing against an attacker's value.
/// - **Every endpoint must be on the issuer's host.** Not mandated by the spec,
///   but a discovery document is fetched before anything is verified, so a
///   tampered one could point `token_endpoint` at an attacker's server — and the
///   token exchange sends the client secret and the authorization code there.
///   That is credential theft with no signature involved, so the host is pinned
///   rather than trusted.
pub(super) fn parse_discovery(
    body: &[u8],
    expected_issuer: &str,
) -> Result<Discovery, VerifyError> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| VerifyError::Claims(e.to_string()))?;
    let get = |k: &str| -> Result<String, VerifyError> {
        v.get(k)
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or(VerifyError::Malformed(
                "discovery document is missing a field",
            ))
    };
    let issuer = get("issuer")?;
    if issuer != expected_issuer {
        return Err(VerifyError::Discovery(format!(
            "discovery document declares issuer {issuer:?}, expected {expected_issuer:?}"
        )));
    }
    let d = Discovery {
        authorization_endpoint: get("authorization_endpoint")?,
        token_endpoint: get("token_endpoint")?,
        jwks_uri: get("jwks_uri")?,
        scopes_supported: v
            .get("scopes_supported")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            }),
        issuer,
    };
    let host =
        garmr_core::host_of(&d.issuer).ok_or(VerifyError::Malformed("issuer is not a URL"))?;
    for (name, url) in [
        ("authorization_endpoint", &d.authorization_endpoint),
        ("token_endpoint", &d.token_endpoint),
        ("jwks_uri", &d.jwks_uri),
    ] {
        // Also refuse a non-https endpoint: the code and the client secret cross
        // this wire, and a downgrade would make every check above irrelevant.
        if !url.starts_with("https://") {
            return Err(VerifyError::Discovery(format!(
                "{name} is not https: {url}"
            )));
        }
        if garmr_core::host_of(url) != Some(host) {
            return Err(VerifyError::Discovery(format!(
                "{name} host does not match the issuer ({url} vs {host})"
            )));
        }
    }
    Ok(d)
}

/// The ID token out of a token-endpoint response.
///
/// Only `id_token` is read. The access token is for calling the IdP's own APIs,
/// which garmr does not do — and holding a credential with no use for it is
/// gratuitous exposure.
pub(super) fn parse_token_response(body: &[u8]) -> Result<String, VerifyError> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| VerifyError::Claims(e.to_string()))?;
    // An OAuth error response is a 4xx with a JSON body; surface its `error`
    // rather than the useless "missing id_token", so a misconfigured client id
    // says so instead of looking like a protocol bug.
    if let Some(err) = v.get("error").and_then(|x| x.as_str()) {
        let desc = v
            .get("error_description")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        return Err(VerifyError::Discovery(format!(
            "token endpoint refused the exchange: {err} {desc}"
        )));
    }
    v.get("id_token")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or(VerifyError::Malformed("token response has no id_token"))
}

// ------------------------------------------------------- pending logins -----

/// How long an authorization request may stay outstanding. Long enough for a
/// human to complete an MFA prompt at the IdP, short enough that an abandoned
/// login is not a durable target.
const PENDING_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Holds the started login in the browser that started it.
///
/// `__Host-` makes the browser refuse the cookie unless it was set by this exact
/// host over HTTPS, so a sibling subdomain cannot plant one. `SameSite=Lax`, not
/// `Strict`: the callback IS a cross-site navigation, and a strict cookie would be
/// withheld from it.
const LOGIN_COOKIE: &str = "__Host-garmr_sso";

fn login_cookie_str(value: &str, max_age: u64) -> String {
    format!("{LOGIN_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={max_age}")
}

/// One authorization request, as it leaves for the IdP.
pub(super) struct StartedLogin {
    pub state: String,
    pub nonce: String,
    /// The hash of the PKCE verifier. The verifier itself stays here until
    /// [`PendingLogins::resume`] derives it for the token exchange.
    pub challenge: String,
    /// For the browser to hold until the callback.
    pub cookie: String,
}

/// One authorization request that came back to the browser it left from.
pub(super) struct ResumedLogin {
    ticket: Ticket,
    verifier: String,
    nonce: String,
}

/// The authorization requests in flight, of which the server remembers none: see
/// [`super::ticket`] for why that is what keeps one client from locking out the
/// rest.
///
/// `state` is the CSRF defence, and it only is one when it is tied to the browser.
/// A callback is accepted when the state in the URL matches the login this browser
/// holds in its cookie. Checking merely that the server issued the state, as this
/// once did, lets an attacker start a login of their own and feed the victim the
/// callback URL: the victim is then silently working as the attacker.
pub(super) struct PendingLogins {
    tickets: TicketOffice,
}

impl Default for PendingLogins {
    fn default() -> Self {
        Self {
            tickets: TicketOffice::new(PENDING_TTL),
        }
    }
}

impl PendingLogins {
    /// Start a login. Never refuses and stores nothing.
    pub(super) fn start(&self) -> StartedLogin {
        let t = self.tickets.issue(Purpose::Sso);
        StartedLogin {
            state: self.tickets.secret("state", &t),
            nonce: self.tickets.secret("nonce", &t),
            challenge: s256_challenge(&self.verifier(&t)),
            cookie: self.tickets.seal(&t),
        }
    }

    /// 43 characters of base64url: RFC 7636's floor for a verifier, and unguessable,
    /// which is the property that matters.
    fn verifier(&self, t: &Ticket) -> String {
        self.tickets.secret("verifier", t)
    }

    /// Match a callback's `state` against the login its browser holds. Does not
    /// consume it: the code exchange comes first, and a transient IdP outage must
    /// leave the login restartable instead of burning it.
    pub(super) fn resume(&self, cookie: &str, state: &str) -> Option<ResumedLogin> {
        let ticket = self.tickets.open(cookie, Purpose::Sso)?;
        self.tickets
            .matches("state", &ticket, state)
            .then(|| ResumedLogin {
                verifier: self.verifier(&ticket),
                nonce: self.tickets.secret("nonce", &ticket),
                ticket,
            })
    }
}

/// Build the IdP authorization URL for a started login.
///
/// `redirect_uri` must be the exact string registered at the IdP — a mismatch is
/// rejected there, which is the desired behaviour: it is the IdP's guarantee
/// that a code cannot be delivered to an attacker's endpoint.
pub(super) fn authorization_url(
    d: &Discovery,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    login: &StartedLogin,
) -> String {
    let q = |v: &str| urlencode(v);
    format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}\
&code_challenge={}&code_challenge_method=S256",
        d.authorization_endpoint,
        q(client_id),
        q(redirect_uri),
        q(scope),
        q(&login.state),
        q(&login.nonce),
        q(&login.challenge),
    )
}

/// Percent-encode for a query value. Hand-rolled over the unreserved set from
/// RFC 3986 — anything not explicitly safe is escaped, so a new character can
/// never be let through by omission.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ------------------------------------------------------- completing a login -

/// Everything the callback needs that is NOT a network call.
///
/// Split out so the whole decision — state redemption, signature, claims,
/// role — is exercised end to end in tests against a locally signed token, with
/// no IdP and no HTTP. The handler around this only fetches bytes.
pub(super) struct CallbackInput<'a> {
    pub login: &'a ResumedLogin,
    /// The `id_token` from the token endpoint's response.
    pub id_token: &'a str,
    pub keys: &'a [Jwk],
    pub policy: &'a garmr_core::oidc::OidcPolicy,
    pub now: i64,
}

/// Why a callback did not become a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LoginFailure {
    /// The `state` was not issued to this browser, was already used, or expired.
    UnknownState,
    /// The token is not authentic.
    Verify(VerifyError),
    /// The token is authentic but this deployment will not accept it.
    Policy(String),
}

impl std::fmt::Display for LoginFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Deliberately vague to the CALLER (the log carries the detail): an
            // unknown state is either a stale tab or an attack, and telling the
            // two apart is the operator's job, not the visitor's.
            LoginFailure::UnknownState => write!(
                f,
                "this login request is not recognised; go to /login and try again"
            ),
            LoginFailure::Verify(e) => write!(f, "{e}"),
            LoginFailure::Policy(e) => write!(f, "{e}"),
        }
    }
}

/// Turn a callback into a validated login, consuming the pending state.
///
/// Called once the IdP has accepted the authorization code. Order matters and is
/// not incidental:
///
/// 1. **Redeem the state first.** It is single-use, so even a token that fails
///    every later check has spent it — otherwise a caller could probe repeatedly
///    against one outstanding login.
/// 2. **Signature before claims.** Reading claims from an unverified token means
///    making decisions on attacker-supplied data.
/// 3. **Nonce from the started login**, never from the request: a nonce the
///    caller supplies is not a commitment to anything.
pub(super) fn complete_login(
    pending: &PendingLogins,
    input: CallbackInput<'_>,
) -> Result<garmr_core::oidc::OidcLogin, LoginFailure> {
    if !pending.tickets.spend(&input.login.ticket) {
        return Err(LoginFailure::UnknownState);
    }
    let claims = verify(input.id_token, input.keys, &input.policy.groups_claim)
        .map_err(LoginFailure::Verify)?;
    garmr_core::oidc::validate(&claims, input.policy, Some(&input.login.nonce), input.now)
        .map_err(|r| LoginFailure::Policy(r.to_string()))
}

// -------------------------------------------------------------- the client --

/// OIDC configuration. Absent = the feature does not exist in this deployment:
/// no routes, no button, nothing to misconfigure halfway.
#[derive(Debug, Clone)]
pub(super) struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Must byte-match what is registered at the IdP; the IdP's comparison is
    /// what guarantees a code cannot be delivered to an attacker's endpoint.
    pub redirect_uri: String,
    /// The origin the console is served at when it is reached through SSO, for the
    /// CSRF guard. Derived from `redirect_uri`.
    pub origin: String,
    pub policy: garmr_core::oidc::OidcPolicy,
}

/// What the environment says about SSO.
pub(super) enum OidcSetup {
    Off,
    /// Some settings are there and these are not (or make no sense). Refused rather
    /// than half-enabled — a login button that leads to a broken redirect teaches
    /// operators to ignore errors — but NOT the same as `Off`: this operator meant
    /// to require a login, so the surface must not be served open.
    Incomplete(Vec<&'static str>),
    Ready(OidcConfig),
}

impl OidcConfig {
    #[cfg(test)]
    pub(super) fn for_test(
        issuer: &str,
        groups_claim: &str,
        roles: &[(&str, garmr_core::Role)],
    ) -> Self {
        let redirect_uri = "https://garmr.test/auth/oidc/callback".to_string();
        Self {
            origin: origin_of(&redirect_uri).unwrap(),
            redirect_uri,
            issuer: issuer.into(),
            client_id: "garmr".into(),
            client_secret: "not-a-real-secret".into(),
            policy: garmr_core::oidc::OidcPolicy {
                issuer: issuer.into(),
                client_id: "garmr".into(),
                role_map: roles.iter().map(|(g, r)| (g.to_string(), *r)).collect(),
                groups_claim: groups_claim.into(),
                max_skew_secs: 60,
            },
        }
    }

    pub(super) fn from_env() -> OidcSetup {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> OidcSetup {
        let get = |k: &str| var(k).filter(|v| !v.trim().is_empty());
        const REDIRECT: &str = "GARMR_OIDC_REDIRECT_URI";
        const REQUIRED: [&str; 4] = [
            "GARMR_OIDC_ISSUER",
            "GARMR_OIDC_CLIENT_ID",
            "GARMR_OIDC_CLIENT_SECRET",
            REDIRECT,
        ];
        let missing: Vec<&'static str> =
            REQUIRED.into_iter().filter(|k| get(k).is_none()).collect();
        if missing.len() == REQUIRED.len() {
            return OidcSetup::Off;
        }
        let [Some(issuer), Some(client_id), Some(client_secret), Some(redirect_uri)] =
            REQUIRED.map(get)
        else {
            return OidcSetup::Incomplete(missing);
        };
        let Some(origin) = origin_of(&redirect_uri) else {
            return OidcSetup::Incomplete(vec![REDIRECT]);
        };
        // group -> role, as `soc-admins=admin,soc-analysts=analyst`. An empty or
        // unparseable map means nobody can log in, which is the safe direction:
        // a typo locks the door rather than opening it wide.
        let mut role_map = std::collections::BTreeMap::new();
        for pair in get("GARMR_OIDC_ROLE_MAP").unwrap_or_default().split(',') {
            match pair
                .split_once('=')
                .map(|(g, r)| (g.trim(), r.trim().parse::<garmr_core::Role>()))
            {
                Some((g, Ok(role))) => {
                    role_map.insert(g.to_string(), role);
                }
                _ if pair.trim().is_empty() => {}
                _ => tracing::warn!(entry = pair, "GARMR_OIDC_ROLE_MAP: ignoring this entry"),
            }
        }
        if role_map.is_empty() {
            tracing::warn!(
                "GARMR_OIDC_ROLE_MAP maps no group to a role: nobody can log in with SSO"
            );
        }
        OidcSetup::Ready(Self {
            policy: garmr_core::oidc::OidcPolicy {
                issuer: issuer.clone(),
                client_id: client_id.clone(),
                role_map,
                groups_claim: get("GARMR_OIDC_GROUPS_CLAIM").unwrap_or_else(|| "groups".into()),
                max_skew_secs: 60,
            },
            issuer,
            client_id,
            client_secret,
            redirect_uri,
            origin,
        })
    }
}

/// The browser origin (`https://host[:port]`) a URL belongs to, spelled the way a
/// browser spells it in the `Origin` header.
fn origin_of(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url.trim()).ok()?;
    (matches!(u.scheme(), "https" | "http") && u.has_host())
        .then(|| u.origin().ascii_serialization())
}

/// The relying party: config, the pending-login store, and the IdP metadata it
/// caches.
pub(super) struct OidcClient {
    pub cfg: OidcConfig,
    pub pending: PendingLogins,
    /// Discovery + JWKS, fetched once and refreshed on a verification miss.
    cache: std::sync::Mutex<Option<(Discovery, Vec<Jwk>)>>,
    /// Answers in place of the network, so the real handlers can be driven end to
    /// end. Endpoints must be https, which a test server on loopback is not, and a
    /// flag to relax that would be a way to relax it in production.
    #[cfg(test)]
    stub: Option<StubIdp>,
}

/// `(url, form)` → `(status, body)`; `form` is `None` for a GET.
#[cfg(test)]
pub(super) type StubIdp =
    std::sync::Arc<dyn Fn(&str, Option<&[(&str, &str)]>) -> (u16, Vec<u8>) + Send + Sync>;

impl OidcClient {
    pub(super) fn new(cfg: OidcConfig) -> Self {
        Self {
            cfg,
            pending: PendingLogins::default(),
            cache: std::sync::Mutex::new(None),
            #[cfg(test)]
            stub: None,
        }
    }

    #[cfg(test)]
    pub(super) fn stubbed(cfg: OidcConfig, stub: StubIdp) -> Self {
        Self {
            stub: Some(stub),
            ..Self::new(cfg)
        }
    }

    /// Call the IdP through the egress chokepoint: a GET, or a POST of `form`.
    ///
    /// `EgressClass::Idp` means an air-gapped deployment refuses this by
    /// policy — correctly, since an air-gapped node has no external IdP and
    /// silently reaching one would break the whole stance.
    async fn call(
        &self,
        url: &str,
        form: Option<&[(&str, &str)]>,
    ) -> Result<(u16, Vec<u8>), VerifyError> {
        garmr_core::egress::global()
            .check(garmr_core::EgressClass::Idp, url)
            .map_err(|e| VerifyError::Discovery(format!("egress denied: {e}")))?;
        #[cfg(test)]
        if let Some(stub) = &self.stub {
            return Ok(stub(url, form));
        }
        let http = idp_client()?;
        let req = match form {
            // Secrets go in the POST body, never a query string: URLs end up in
            // proxy logs and browser history, bodies do not.
            Some(f) => http.post(url).form(f),
            None => http.get(url),
        };
        let res = req
            .send()
            .await
            .map_err(|e| VerifyError::Discovery(format!("calling {url}: {e}")))?;
        let status = res.status().as_u16();
        let body = res
            .bytes()
            .await
            .map_err(|e| VerifyError::Discovery(format!("reading {url}: {e}")))?;
        Ok((status, body.to_vec()))
    }

    async fn get(&self, url: &str) -> Result<Vec<u8>, VerifyError> {
        let (status, body) = self.call(url, None).await?;
        if !(200..300).contains(&status) {
            return Err(VerifyError::Discovery(format!("{url} returned {status}")));
        }
        Ok(body)
    }

    /// Discovery + JWKS, cached. `refresh` forces a re-fetch, which is how a
    /// rotated signing key is picked up: a token whose `kid` is unknown means
    /// the cache is stale, not that the token is bad.
    async fn metadata(&self, refresh: bool) -> Result<(Discovery, Vec<Jwk>), VerifyError> {
        if !refresh {
            if let Some(c) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                return Ok(c);
            }
        }
        let doc = self
            .get(&format!(
                "{}/.well-known/openid-configuration",
                self.cfg.issuer.trim_end_matches('/')
            ))
            .await?;
        let d = parse_discovery(&doc, &self.cfg.issuer)?;
        let keys = parse_jwks(&self.get(&d.jwks_uri).await?)?;
        if keys.is_empty() {
            return Err(VerifyError::Discovery(format!(
                "{} publishes no signing key garmr can use (RSA of at least 2048 bits, or EC P-256)",
                d.jwks_uri
            )));
        }
        let pair = (d, keys);
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some(pair.clone());
        Ok(pair)
    }

    /// Exchange an authorization code for an ID token.
    async fn exchange(
        &self,
        d: &Discovery,
        code: &str,
        verifier: &str,
    ) -> Result<String, VerifyError> {
        // The status is not checked: an OAuth error is a 4xx whose body names the
        // problem, and `parse_token_response` reports it.
        let (_, body) = self
            .call(
                &d.token_endpoint,
                Some(&[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", &self.cfg.redirect_uri),
                    ("client_id", &self.cfg.client_id),
                    ("client_secret", &self.cfg.client_secret),
                    ("code_verifier", verifier),
                ]),
            )
            .await?;
        parse_token_response(&body)
    }
}

/// The HTTP client for IdP calls.
///
/// Redirects are REFUSED. Every fetch here is egress-checked against a specific
/// destination, and a followed redirect would land somewhere that check never
/// saw — an IdP (or anyone who can answer as one) could point the JWKS fetch at
/// a link-local metadata address and turn a login into an SSRF. Refusing means
/// a relocated endpoint surfaces as an error an operator fixes in config, which
/// is the correct place for it.
fn idp_client() -> Result<reqwest::Client, VerifyError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| VerifyError::Discovery(format!("building the IdP client: {e}")))
}

// ------------------------------------------------------------- the routes ---

/// GET /auth/oidc/start — begin a login by redirecting to the IdP.
pub(super) async fn start(State(st): State<super::ApiState>) -> Response {
    let Some(client) = st.oidc.as_ref() else {
        return (StatusCode::NOT_FOUND, "SSO is not configured").into_response();
    };
    let d = match client.metadata(false).await {
        Ok((d, _)) => d,
        Err(e) => return unreachable_idp(&e),
    };
    let login = client.pending.start();
    let url = authorization_url(
        &d,
        &client.cfg.client_id,
        &client.cfg.redirect_uri,
        requested_scopes(&d),
        &login,
    );
    (
        [(
            header::SET_COOKIE,
            login_cookie_str(&login.cookie, PENDING_TTL.as_secs()),
        )],
        axum::response::Redirect::to(&url),
    )
        .into_response()
}

/// The operator needs the detail; the visitor gets a generic failure, because this
/// text is reachable without authenticating.
fn unreachable_idp(e: &VerifyError) -> Response {
    tracing::error!(error = %e, "OIDC: identity provider metadata unavailable");
    (
        StatusCode::BAD_GATEWAY,
        "the identity provider is unreachable",
    )
        .into_response()
}

/// GET /auth/oidc/callback?code=&state= — finish the login.
pub(super) async fn callback(
    State(st): State<super::ApiState>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let (Some(client), Some(sessions)) = (st.oidc.as_ref(), st.sessions.as_ref()) else {
        return (StatusCode::NOT_FOUND, "SSO is not configured").into_response();
    };
    // The IdP reports user-facing failures (a denied consent, an expired
    // request) here rather than by not calling back at all.
    if let Some(err) = q.get("error") {
        tracing::warn!(error = %err, "OIDC: the identity provider refused the authorization");
        return (StatusCode::UNAUTHORIZED, "login was not completed").into_response();
    }
    let (Some(code), Some(state)) = (q.get("code"), q.get("state")) else {
        return (StatusCode::BAD_REQUEST, "missing code or state").into_response();
    };

    // Before anything else, and before any call to the IdP: did THIS browser start
    // this login?
    let resumed = super::session::cookie(&headers, LOGIN_COOKIE)
        .and_then(|c| client.pending.resume(&c, state));
    let Some(login) = resumed else {
        tracing::warn!("OIDC: callback for a login this browser did not start");
        return (
            StatusCode::UNAUTHORIZED,
            LoginFailure::UnknownState.to_string(),
        )
            .into_response();
    };

    let (d, mut keys) = match client.metadata(false).await {
        Ok(m) => m,
        Err(e) => return unreachable_idp(&e),
    };
    let id_token = match client.exchange(&d, code, &login.verifier).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "OIDC: token exchange failed");
            return (StatusCode::UNAUTHORIZED, "login was not completed").into_response();
        }
    };

    // An unknown kid means our cached JWKS predates a key rotation, not that the
    // token is forged — refresh once and retry before refusing a real login.
    if let Ok(claims_kid) = kid_of(&id_token) {
        if !keys.iter().any(|k| k.kid == claims_kid) {
            if let Ok((_, fresh)) = client.metadata(true).await {
                keys = fresh;
            }
        }
    }

    let now = chrono::Utc::now().timestamp();
    let who = match complete_login(
        &client.pending,
        CallbackInput {
            login: &login,
            id_token: &id_token,
            keys: &keys,
            policy: &client.cfg.policy,
            now,
        },
    ) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "OIDC: login refused");
            crate::audit::record_best_effort(
                garmr_audit::AuditRecord::new(garmr_audit::action::AUTH_LOGIN_FAILED, "session")
                    .actor(garmr_audit::ActorType::Human, "unknown", None)
                    .auth_method("oidc")
                    .outcome(garmr_audit::Outcome::Failure)
                    .reason(e.to_string()),
            );
            return (StatusCode::UNAUTHORIZED, e.to_string()).into_response();
        }
    };

    let local = super::principals::local_names(&st);
    let (user, cookie) = match sessions.login_federated(&client.cfg.issuer, &who, &local) {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    crate::audit::record_best_effort(
        garmr_audit::AuditRecord::new(garmr_audit::action::AUTH_LOGIN, "session")
            .actor(
                garmr_audit::ActorType::Human,
                user,
                Some(&format!("{:?}", who.role)),
            )
            .auth_method("oidc")
            .outcome(garmr_audit::Outcome::Success)
            // The IdP's own id for the person: the name above is garmr's, and a
            // reviewer matching the two systems needs the one that never changes.
            .reason(format!("subject {}", who.subject)),
    );
    let mut set = HeaderMap::new();
    for c in [
        super::session::session_set_cookie(&cookie),
        login_cookie_str("", 0),
    ] {
        match c.parse() {
            Ok(v) => set.append(header::SET_COOKIE, v),
            Err(e) => return super::oops(e).into_response(),
        };
    }
    (set, Html(LANDING_HTML)).into_response()
}

/// Where a finished SSO login lands, instead of a redirect to `/`.
///
/// The session cookie is `SameSite=Strict`, and a browser judges that by who
/// started the navigation. This one was started by the identity provider, and a
/// redirect continues it, so `/` would be requested WITHOUT the cookie just set and
/// answer with the login page: logged in, and shown a login button. A page of our
/// own that navigates on makes the next request same-site. A meta refresh and not a
/// script, so the content security policy needs no exception.
const LANDING_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="color-scheme" content="light dark">
<meta http-equiv="refresh" content="0;url=/"><title>Logged in to garmr</title></head>
<body><p>You are logged in. <a href="/">Open garmr</a></p></body>
</html>"#;

/// The `kid` from a token header, without verifying anything — used only to
/// decide whether a cache refresh might help.
fn kid_of(token: &str) -> Result<String, VerifyError> {
    let h = token
        .split('.')
        .next()
        .ok_or(VerifyError::Malformed("no header"))?;
    let v: serde_json::Value =
        serde_json::from_slice(&b64(h)?).map_err(|_| VerifyError::Malformed("bad header JSON"))?;
    Ok(v.get("kid")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testkit::{self, b64 as b64e, FakeIdp, RsaKey, Server, Setup, TestKey};
    use garmr_core::Role;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::json;

    fn verify(token: &str, keys: &[Jwk]) -> Result<IdTokenClaims, VerifyError> {
        super::verify(token, keys, "groups")
    }

    fn rsa_jwk(kid: &str) -> Jwk {
        let key = RsaKey::shared();
        Jwk::rsa(kid.into(), key.n.clone(), key.e.clone()).expect("a 2048-bit key")
    }

    /// Mint a real ES256 token, the way the IdP would.
    fn issue(kid: &str, payload: &serde_json::Value, sk: &SigningKey) -> String {
        let header = serde_json::json!({"alg": "ES256", "typ": "JWT", "kid": kid});
        let h = b64e(header.to_string().as_bytes());
        let p = b64e(payload.to_string().as_bytes());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", b64e(sig.to_bytes()))
    }

    fn keypair(kid: &str) -> (SigningKey, Jwk) {
        // Deterministic key: a fixed scalar keeps the test reproducible.
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        (
            sk,
            Jwk::p256(
                kid.to_string(),
                bytes[1..33].to_vec(),
                bytes[33..65].to_vec(),
            )
            .unwrap(),
        )
    }

    /// The JWKS entry for a P-256 key.
    fn p256_entry(jwk: &Jwk) -> serde_json::Value {
        let KeyMaterial::P256 { x, y } = &jwk.material else {
            unreachable!("only called with P-256 keys")
        };
        json!({"kty": "EC", "crv": "P-256", "use": "sig", "kid": jwk.kid,
               "x": b64e(x), "y": b64e(y)})
    }

    fn payload() -> serde_json::Value {
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "u-123",
            "aud": "garmr",
            "exp": 2_000_000_000i64,
            "groups": ["soc-admins"],
            "preferred_username": "henrik"
        })
    }

    #[test]
    fn a_genuine_token_verifies_and_yields_its_claims() {
        let (sk, jwk) = keypair("k1");
        let claims = verify(&issue("k1", &payload(), &sk), &[jwk]).unwrap();
        assert_eq!(claims.sub, "u-123");
        assert_eq!(claims.aud, vec!["garmr".to_string()]);
        assert_eq!(claims.groups, vec!["soc-admins".to_string()]);
    }

    #[test]
    fn a_tampered_payload_is_refused() {
        // The attack that matters: keep the signature, swap the claims. Here the
        // caller promotes themselves to a group the IdP never asserted.
        let (sk, jwk) = keypair("k1");
        let token = issue("k1", &payload(), &sk);
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = serde_json::json!({
            "iss": "https://idp.example.com", "sub": "u-123", "aud": "garmr",
            "exp": 2_000_000_000i64, "groups": ["soc-admins", "root"]
        });
        let p = b64e(forged.to_string().as_bytes());
        parts[1] = &p;
        assert_eq!(
            verify(&parts.join("."), &[jwk]).unwrap_err(),
            VerifyError::BadSignature
        );
    }

    #[test]
    fn alg_none_is_refused() {
        // The classic JWT vulnerability: a token asserting it needs no
        // signature. It must die on the algorithm check, before any key lookup.
        let header = b64e(br#"{"alg":"none","typ":"JWT"}"#);
        let p = b64e(payload().to_string().as_bytes());
        let (_, jwk) = keypair("k1");
        assert_eq!(
            verify(&format!("{header}.{p}."), &[jwk]).unwrap_err(),
            VerifyError::UnsupportedAlg("none".into())
        );
    }

    #[test]
    fn a_genuine_rs256_token_verifies_through_a_published_jwks() {
        // What Microsoft Entra ID sends, and what every OpenID provider must
        // support. This used to be refused outright, so Entra could not be used.
        let key = RsaKey::shared();
        let doc = json!({"keys": [
            {"kty": "RSA", "use": "sig", "kid": "r1", "n": b64e(&key.n), "e": b64e(&key.e)},
        ]});
        let keys = parse_jwks(doc.to_string().as_bytes()).unwrap();
        let token = key.jws(
            &json!({"alg": "RS256", "typ": "JWT", "kid": "r1"}),
            &payload(),
        );
        assert_eq!(verify(&token, &keys).unwrap().sub, "u-123");
        // And it is a check, not a formality: change one claim and it fails.
        let parts: Vec<&str> = token.split('.').collect();
        let mut claims = payload();
        claims["groups"] = json!(["root"]);
        let forged = format!("{}.{}.{}", parts[0], b64e(claims.to_string()), parts[2]);
        assert_eq!(
            verify(&forged, &keys).unwrap_err(),
            VerifyError::BadSignature
        );
    }

    #[test]
    fn every_other_algorithm_is_refused_before_a_key_is_looked_at() {
        // The dangerous outcome is accepting one unverified. HS256 is the classic:
        // "signed" with the provider's PUBLIC key as the shared secret.
        for alg in [
            "HS256", "HS512", "RS1", "RS512", "PS256", "ES384", "rs256", "",
        ] {
            let header = json!({"alg": alg, "kid": "k1"});
            let token = format!("{}.{}.AAAA", b64e(header.to_string()), b64e("{}"));
            assert_eq!(
                verify(&token, &[rsa_jwk("k1")]).unwrap_err(),
                VerifyError::UnsupportedAlg(alg.into())
            );
        }
    }

    #[test]
    fn the_published_key_decides_the_algorithm_and_not_the_header() {
        // An ES256 token pointing at an RSA key, and the other way round: both are
        // algorithms garmr implements, and neither may be used with that key.
        let (sk, ec) = keypair("k1");
        assert!(matches!(
            verify(&issue("k1", &payload(), &sk), &[rsa_jwk("k1")]),
            Err(VerifyError::AlgMismatch { key: "RS256", .. })
        ));
        let rs = RsaKey::shared().jws(&json!({"alg": "RS256", "kid": "k1"}), &payload());
        assert!(matches!(
            verify(&rs, std::slice::from_ref(&ec)),
            Err(VerifyError::AlgMismatch { key: "ES256", .. })
        ));
        // A kid is only unique per key type, so publishing both is fine.
        let both = [ec, rsa_jwk("k1")];
        assert!(verify(&rs, &both).is_ok());
        assert!(verify(&issue("k1", &payload(), &sk), &both).is_ok());
    }

    #[test]
    fn a_small_rsa_key_is_never_used() {
        let e = vec![1, 0, 1];
        let bits = |n: usize| {
            // A number of exactly `n` bits.
            let mut v = vec![0xffu8; n.div_ceil(8)];
            v[0] >>= v.len() * 8 - n;
            v
        };
        assert!(Jwk::rsa("k".into(), bits(1024), e.clone()).is_none());
        // ring rounds up to whole bytes and would take this one.
        assert!(Jwk::rsa("k".into(), bits(2047), e.clone()).is_none());
        assert!(Jwk::rsa("k".into(), bits(2048), e.clone()).is_some());
        // Zero bytes in front do not make a key longer.
        let mut padded = vec![0u8; 200];
        padded.extend(bits(1024));
        assert!(Jwk::rsa("k".into(), padded, e).is_none());
        assert!(Jwk::rsa("k".into(), vec![], vec![]).is_none());
    }

    #[test]
    fn group_membership_is_read_from_the_configured_claim() {
        // Entra puts app roles in `roles`. The setting existed and was ignored.
        let (sk, jwk) = keypair("k1");
        let mut pl = payload();
        pl["roles"] = json!(["soc-analyst"]);
        let token = issue("k1", &pl, &sk);
        let keys = [jwk];
        let groups = |claim: &str| super::verify(&token, &keys, claim).unwrap().groups;
        assert_eq!(groups("roles"), vec!["soc-analyst".to_string()]);
        assert_eq!(groups("groups"), vec!["soc-admins".to_string()]);
        assert!(groups("absent").is_empty());
    }

    #[test]
    fn a_signature_from_the_wrong_key_is_refused() {
        // A token genuinely signed — by someone else's key. Publishing a JWK is
        // not a claim about who may sign for this issuer.
        let (sk, jwk) = keypair("k1");
        let other = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let token = issue("k1", &payload(), &other);
        assert_eq!(
            verify(&token, &[jwk]).unwrap_err(),
            VerifyError::BadSignature
        );
        // And a kid nobody published is an explicit refusal, not a fallback to
        // trying every key.
        let (sk2, jwk2) = keypair("k2");
        let _ = sk2;
        assert!(matches!(
            verify(&issue("k-unknown", &payload(), &sk), &[jwk2]),
            Err(VerifyError::UnknownKey(_))
        ));
    }

    #[test]
    fn a_kidless_token_is_ambiguous_when_several_keys_are_published() {
        // Trying every key would mean a key retired years ago still validates
        // tokens, so ambiguity is refused rather than resolved by guessing.
        let (sk, jwk1) = keypair("k1");
        let (_, jwk2) = keypair("k2");
        let header = b64e(br#"{"alg":"ES256","typ":"JWT"}"#);
        let p = b64e(payload().to_string().as_bytes());
        let sig: Signature = sk.sign(format!("{header}.{p}").as_bytes());
        let token = format!("{header}.{p}.{}", b64e(sig.to_bytes()));
        assert!(matches!(
            verify(&token, &[jwk1.clone(), jwk2]),
            Err(VerifyError::Malformed(_))
        ));
        // With exactly one published key it is unambiguous, so it verifies.
        assert!(verify(&token, &[jwk1]).is_ok());
    }

    #[test]
    fn malformed_shapes_are_refused_before_any_crypto() {
        let (_, jwk) = keypair("k1");
        for bad in ["", "onlyonepart", "two.parts", "a.b.c.d"] {
            assert!(
                matches!(
                    verify(bad, std::slice::from_ref(&jwk)),
                    Err(VerifyError::Malformed(_))
                ),
                "{bad:?} should be malformed"
            );
        }
    }

    #[test]
    fn an_aud_array_is_normalised_like_a_single_string() {
        // Both shapes appear in the wild; the core's audience check sees a list
        // either way, so a multi-audience token is not silently rejected.
        let (sk, jwk) = keypair("k1");
        let mut pl = payload();
        pl["aud"] = serde_json::json!(["other-app", "garmr"]);
        let claims = verify(&issue("k1", &pl, &sk), &[jwk]).unwrap();
        assert_eq!(
            claims.aud,
            vec!["other-app".to_string(), "garmr".to_string()]
        );
    }

    // ------------------------------------------------------------ PKCE ------

    #[test]
    fn the_s256_challenge_matches_the_rfc_7636_test_vector() {
        // RFC 7636 Appendix B. Matching the published vector is the only way to
        // know the encoding is right: a subtly wrong one still produces a
        // plausible string and fails only against a real IdP, at which point the
        // symptom is "login is broken" with no clue where.
        assert_eq!(
            s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_challenge_sent_out_is_the_hash_of_the_verifier_used_later() {
        let p = PendingLogins::default();
        let (a, b) = (p.start(), p.start());
        let (ra, rb) = (resumed(&p, &a), resumed(&p, &b));
        assert_ne!(ra.verifier, rb.verifier, "verifiers must not repeat");
        assert!(
            ra.verifier.len() >= 43,
            "RFC 7636 floor: {}",
            ra.verifier.len()
        );
        assert_eq!(a.challenge, s256_challenge(&ra.verifier));
        // Equal would be `plain` mode: anyone observing the authorization
        // request could redeem the code, which is the whole thing PKCE prevents.
        assert_ne!(a.challenge, ra.verifier);
        // Nor may anything else the browser carries give it away.
        for seen in [&a.state, &a.nonce, &a.cookie] {
            assert!(!seen.contains(&ra.verifier));
        }
    }

    // ------------------------------------------------------------ JWKS ------

    #[test]
    fn jwks_parsing_keeps_usable_signing_keys_and_skips_the_rest() {
        let (_, jwk) = keypair("k1");
        let rsa = RsaKey::shared();
        let (n, e) = (b64e(&rsa.n), b64e(&rsa.e));
        let mut enc = p256_entry(&jwk);
        enc["use"] = json!("enc");
        let doc = json!({"keys": [
            // Right family, wrong curve.
            {"kty": "EC", "crv": "P-384", "kid": "p384", "x": "AA", "y": "AA"},
            // ENCRYPTION keys: must never verify a signature, however well the type
            // matches.
            enc,
            {"kty": "RSA", "use": "enc", "kid": "rsa-enc", "n": n, "e": e},
            // Published for another algorithm.
            {"kty": "RSA", "alg": "PS256", "kid": "rsa-pss", "n": n, "e": e},
            // Too small.
            {"kty": "RSA", "kid": "rsa-1024", "n": b64e([0xff; 128]), "e": e},
            {"kty": "RSA", "kid": "no-modulus", "e": e},
            {"kty": "RSA", "alg": "RS256", "kid": "r1", "n": n, "e": e},
            p256_entry(&jwk),
        ]});
        let keys = parse_jwks(doc.to_string().as_bytes()).unwrap();
        let kids: Vec<&str> = keys.iter().map(|k| k.kid.as_str()).collect();
        assert_eq!(kids, ["r1", "k1"], "only the usable signing keys");
        assert_eq!(keys[1].material, jwk.material);
    }

    #[test]
    fn a_parsed_jwks_key_actually_verifies_a_real_token() {
        // The parse and the verifier must agree on coordinate encoding. Testing
        // them separately would let a byte-order or padding mistake pass both.
        let (sk, jwk) = keypair("k1");
        let doc = json!({"keys": [p256_entry(&jwk)]});
        let keys = parse_jwks(doc.to_string().as_bytes()).unwrap();
        let claims = verify(&issue("k1", &payload(), &sk), &keys).unwrap();
        assert_eq!(claims.sub, "u-123");
    }

    #[test]
    fn a_short_coordinate_is_rejected_rather_than_padded() {
        // A truncated coordinate padded to 32 bytes is a DIFFERENT point, so
        // repairing it would verify signatures against a key nobody published.
        let doc = serde_json::json!({"keys": [
            {"kty": "EC", "crv": "P-256", "kid": "short",
             "x": b64e([1u8; 31]), "y": b64e([2u8; 32])}
        ]});
        assert!(parse_jwks(doc.to_string().as_bytes()).unwrap().is_empty());
    }

    #[test]
    fn no_usable_key_is_empty_but_a_missing_keys_array_is_malformed() {
        let doc = serde_json::json!({"keys": [{"kty": "RSA", "kid": "r1"}]});
        assert!(parse_jwks(doc.to_string().as_bytes()).unwrap().is_empty());
        assert!(matches!(parse_jwks(b"{}"), Err(VerifyError::Malformed(_))));
    }

    // ------------------------------------------------------- discovery ------

    fn disc(issuer: &str, token_ep: &str) -> Vec<u8> {
        serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": token_ep,
            "jwks_uri": format!("{issuer}/jwks"),
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_well_formed_discovery_document_parses() {
        let d = parse_discovery(
            &disc("https://idp.example.com", "https://idp.example.com/token"),
            "https://idp.example.com",
        )
        .unwrap();
        assert_eq!(d.token_endpoint, "https://idp.example.com/token");
        assert_eq!(d.jwks_uri, "https://idp.example.com/jwks");
    }

    #[test]
    fn a_document_declaring_another_issuer_is_refused() {
        // Required by OIDC Discovery precisely because a mismatch means the
        // response came from somewhere else — after which every downstream
        // `iss` check compares against an attacker's value.
        let err = parse_discovery(
            &disc("https://evil.example.net", "https://evil.example.net/token"),
            "https://idp.example.com",
        )
        .unwrap_err();
        assert!(err.to_string().contains("declares issuer"), "{err}");
    }

    #[test]
    fn an_endpoint_on_a_foreign_host_is_refused() {
        // THE attack this guards: the discovery document is fetched before
        // anything is verified, and the token exchange sends the client secret
        // and the authorization code to token_endpoint. Pointing it elsewhere is
        // credential theft with no signature involved.
        let err = parse_discovery(
            &disc(
                "https://idp.example.com",
                "https://attacker.example.net/token",
            ),
            "https://idp.example.com",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("does not match the issuer"),
            "{err}"
        );
    }

    #[test]
    fn a_downgraded_endpoint_is_refused() {
        // http would carry the code and secret in clear, making every check
        // above irrelevant.
        let err = parse_discovery(
            &disc("https://idp.example.com", "http://idp.example.com/token"),
            "https://idp.example.com",
        )
        .unwrap_err();
        assert!(err.to_string().contains("not https"), "{err}");
    }

    #[test]
    fn a_missing_field_is_malformed_rather_than_defaulted() {
        // Defaulting an absent token_endpoint to something plausible is how a
        // login silently talks to the wrong place.
        let body = serde_json::json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/authorize"
        })
        .to_string();
        assert!(matches!(
            parse_discovery(body.as_bytes(), "https://idp.example.com"),
            Err(VerifyError::Malformed(_))
        ));
    }

    #[test]
    fn the_token_response_surfaces_the_idps_own_error() {
        // A misconfigured client id must say so, instead of reporting the
        // useless "no id_token" and sending an operator hunting a protocol bug.
        let body = serde_json::json!({
            "error": "invalid_client",
            "error_description": "client authentication failed"
        })
        .to_string();
        let err = parse_token_response(body.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("invalid_client"), "{err}");
        assert!(
            err.to_string().contains("client authentication failed"),
            "{err}"
        );
    }

    #[test]
    fn only_the_id_token_is_taken_from_the_response() {
        // The access token is for the IdP's own APIs, which garmr does not call.
        // Holding a credential with no use for it is gratuitous exposure.
        let body = serde_json::json!({
            "id_token": "a.b.c",
            "access_token": "secret-access-token",
            "token_type": "Bearer"
        })
        .to_string();
        assert_eq!(parse_token_response(body.as_bytes()).unwrap(), "a.b.c");
    }

    // -------------------------------------------------- pending logins ------

    #[test]
    fn a_login_resumes_only_in_the_browser_that_started_it() {
        // THE login-CSRF defence. The attacker starts a login, finishes it at the
        // IdP as themselves, and gets the victim to open the callback URL. The state
        // in it is genuine and unused, so checking only that the server issued it
        // (as this once did) signs the victim in as the attacker.
        let p = PendingLogins::default();
        let attacker = p.start();
        let victim = p.start();
        assert!(p.resume(&victim.cookie, &attacker.state).is_none());
        assert!(p.resume("", &attacker.state).is_none(), "no login cookie");
        assert!(p.resume(&victim.cookie, "state-we-never-issued").is_none());
        let back = p.resume(&victim.cookie, &victim.state).expect("their own");
        assert_eq!(s256_challenge(&back.verifier), victim.challenge);
        assert_eq!(back.nonce, victim.nonce);
    }

    #[test]
    fn a_flood_of_started_logins_does_not_lock_anyone_out() {
        // The start endpoint is public. It used to refuse everyone once 256 logins
        // were outstanding, which one client could keep true for ten minutes at a
        // time with a request every two seconds.
        let p = PendingLogins::default();
        let real = p.start();
        for _ in 0..5_000 {
            p.start();
        }
        assert!(p.resume(&real.cookie, &real.state).is_some());
        assert_eq!(p.tickets.remembered(), 0, "and it costs no memory");
    }

    #[test]
    fn every_started_login_gets_distinct_state_nonce_and_verifier() {
        // Reuse across logins would break both the CSRF binding and the replay
        // defence at once.
        let p = PendingLogins::default();
        let (a, b) = (p.start(), p.start());
        assert_ne!(a.state, b.state);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.challenge, b.challenge);
    }

    #[test]
    fn the_login_cookie_survives_the_trip_back_and_nothing_wider() {
        let c = login_cookie_str("v", 600);
        // Strict would be withheld from the IdP's redirect, and every login would
        // fail. `__Host-` is refused by the browser without Secure and Path=/.
        for part in ["__Host-", "HttpOnly", "Secure", "SameSite=Lax", "Path=/;"] {
            assert!(c.contains(part), "missing {part} in {c}");
        }
    }

    // -------------------------------------------- authorization request -----

    #[test]
    fn the_authorization_url_carries_pkce_and_escapes_its_parameters() {
        let d = parse_discovery(
            &disc("https://idp.example.com", "https://idp.example.com/token"),
            "https://idp.example.com",
        )
        .unwrap();
        let login = StartedLogin {
            state: "st/ate".into(),
            nonce: "no nce".into(),
            challenge: "chal+lenge".into(),
            cookie: String::new(),
        };
        let url = authorization_url(
            &d,
            "garmr client",
            "https://soc.example.com/auth/oidc/callback",
            requested_scopes(&d),
            &login,
        );
        assert!(url.starts_with("https://idp.example.com/authorize?"));
        assert!(url.contains("code_challenge_method=S256"), "{url}");
        assert!(url.contains("response_type=code"), "{url}");
        // Every value is percent-encoded: an unescaped `&` or `/` in state would
        // let a caller inject additional authorization parameters.
        assert!(url.contains("state=st%2Fate"), "{url}");
        assert!(url.contains("nonce=no%20nce"), "{url}");
        assert!(url.contains("code_challenge=chal%2Blenge"), "{url}");
        assert!(
            url.contains("redirect_uri=https%3A%2F%2Fsoc.example.com%2Fauth%2Foidc%2Fcallback"),
            "{url}"
        );
    }

    #[test]
    fn the_groups_scope_is_only_requested_where_it_exists() {
        // Entra answers an unknown scope with an error page, before the login.
        let with = |scopes: serde_json::Value| {
            let mut doc: serde_json::Value = serde_json::from_slice(&disc(
                "https://idp.example.com",
                "https://idp.example.com/token",
            ))
            .unwrap();
            doc["scopes_supported"] = scopes;
            let d = parse_discovery(doc.to_string().as_bytes(), "https://idp.example.com");
            requested_scopes(&d.unwrap())
        };
        assert_eq!(
            with(json!(["openid", "profile", "email", "offline_access"])),
            "openid profile email"
        );
        assert!(with(json!(["openid", "groups"])).ends_with(" groups"));
        // A provider that does not say keeps what it always got.
        assert!(with(json!(null)).ends_with(" groups"));
    }

    // ------------------------------------------------- the whole flow -------

    /// A stub IdP: the same key that signs tokens is the one published in the
    /// JWKS, which is the only relationship that matters for these tests.
    fn stub_idp() -> (
        p256::ecdsa::SigningKey,
        Vec<Jwk>,
        garmr_core::oidc::OidcPolicy,
    ) {
        let (sk, jwk) = keypair("k1");
        let policy = garmr_core::oidc::OidcPolicy {
            issuer: "https://idp.example.com".into(),
            client_id: "garmr".into(),
            role_map: [("soc-analysts".to_string(), garmr_core::Role::Analyst)]
                .into_iter()
                .collect(),
            groups_claim: "groups".into(),
            max_skew_secs: 60,
        };
        (sk, vec![jwk], policy)
    }

    fn id_token(sk: &p256::ecdsa::SigningKey, nonce: &str, groups: serde_json::Value) -> String {
        issue(
            "k1",
            &serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "u-1",
                "aud": "garmr",
                "exp": 4_000_000_000i64,
                "nonce": nonce,
                "preferred_username": "henrik",
                "groups": groups
            }),
            sk,
        )
    }

    /// A started login, back from the IdP in the browser it left from.
    fn resumed(p: &PendingLogins, s: &StartedLogin) -> ResumedLogin {
        p.resume(&s.cookie, &s.state).expect("its own login")
    }

    #[test]
    fn a_full_login_round_trip_yields_the_mapped_role() {
        // Start → IdP signs a token bound to OUR nonce → callback → session.
        let (sk, keys, policy) = stub_idp();
        let pending = PendingLogins::default();
        let started = pending.start();
        let login = complete_login(
            &pending,
            CallbackInput {
                login: &resumed(&pending, &started),
                id_token: &id_token(&sk, &started.nonce, serde_json::json!(["soc-analysts"])),
                keys: &keys,
                policy: &policy,
                now: 1_760_000_000,
            },
        )
        .unwrap();
        assert_eq!(login.role, garmr_core::Role::Analyst);
        assert_eq!(login.subject, "u-1");
        assert_eq!(login.display, "henrik");
    }

    #[test]
    fn a_token_bound_to_another_logins_nonce_is_refused() {
        // The replay this whole dance exists to stop: a genuine, correctly
        // signed token from a DIFFERENT login attempt must not complete this one.
        let (sk, keys, policy) = stub_idp();
        let pending = PendingLogins::default();
        let (a, b) = (pending.start(), pending.start());
        let err = complete_login(
            &pending,
            CallbackInput {
                login: &resumed(&pending, &a),
                id_token: &id_token(&sk, &b.nonce, serde_json::json!(["soc-analysts"])),
                keys: &keys,
                policy: &policy,
                now: 1_760_000_000,
            },
        )
        .unwrap_err();
        assert!(matches!(err, LoginFailure::Policy(_)), "{err}");
    }

    #[test]
    fn the_state_is_spent_even_when_the_token_is_rejected() {
        // Otherwise one outstanding login could be probed repeatedly — with a
        // forged token, a wrong key, anything — until something got through.
        let (sk, keys, policy) = stub_idp();
        let pending = PendingLogins::default();
        let started = pending.start();
        let (login, nonce) = (resumed(&pending, &started), started.nonce);
        // Unmapped group: authentic token, refused by policy.
        let bad = id_token(&sk, &nonce, serde_json::json!(["all-employees"]));
        assert!(complete_login(
            &pending,
            CallbackInput {
                login: &login,
                id_token: &bad,
                keys: &keys,
                policy: &policy,
                now: 1_760_000_000
            }
        )
        .is_err());
        // The same state must now be gone, even with a perfect token.
        let good = id_token(&sk, &nonce, serde_json::json!(["soc-analysts"]));
        assert_eq!(
            complete_login(
                &pending,
                CallbackInput {
                    login: &login,
                    id_token: &good,
                    keys: &keys,
                    policy: &policy,
                    now: 1_760_000_000
                }
            )
            .unwrap_err(),
            LoginFailure::UnknownState
        );
    }

    #[test]
    fn a_forged_token_never_reaches_the_claim_stage() {
        // Signature before claims: reading claims from an unverified token is
        // deciding on attacker-supplied data.
        let (_sk, keys, policy) = stub_idp();
        let attacker = p256::ecdsa::SigningKey::from_slice(&[3u8; 32]).unwrap();
        let pending = PendingLogins::default();
        let started = pending.start();
        let (login, nonce) = (resumed(&pending, &started), started.nonce);
        let forged = id_token(&attacker, &nonce, serde_json::json!(["soc-analysts"]));
        assert_eq!(
            complete_login(
                &pending,
                CallbackInput {
                    login: &login,
                    id_token: &forged,
                    keys: &keys,
                    policy: &policy,
                    now: 1_760_000_000
                }
            )
            .unwrap_err(),
            LoginFailure::Verify(VerifyError::BadSignature)
        );
    }

    #[test]
    fn the_failure_shown_to_a_visitor_does_not_say_which_check_failed() {
        // An unknown state is either a stale browser tab or an attack in
        // progress; distinguishing them is the operator's job from the log, not
        // something to hand the caller.
        let msg = LoginFailure::UnknownState.to_string();
        assert!(!msg.contains("state"), "{msg}");
        assert!(!msg.contains("expired"), "{msg}");
    }

    // ------------------------------------------------------ config gate -----

    fn setup(vars: &[(&str, &str)]) -> OidcSetup {
        OidcConfig::from_vars(|k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        })
    }

    const FULL: [(&str, &str); 4] = [
        ("GARMR_OIDC_ISSUER", "https://idp.example.com"),
        ("GARMR_OIDC_CLIENT_ID", "garmr"),
        ("GARMR_OIDC_CLIENT_SECRET", "s3cret"),
        ("GARMR_OIDC_REDIRECT_URI", "https://SOC.example.com:443/cb"),
    ];

    #[test]
    fn a_partly_configured_idp_is_neither_on_nor_off() {
        // Not on: a login button leading to a broken redirect teaches operators to
        // ignore errors. Not off either: someone meant to require a login here, and
        // "off" would serve the whole surface open because of one missing variable.
        assert!(matches!(setup(&[]), OidcSetup::Off));
        assert!(matches!(
            setup(&[("GARMR_OIDC_ISSUER", "  ")]),
            OidcSetup::Off
        ));
        for i in 0..FULL.len() {
            let mut vars = FULL.to_vec();
            let (gone, _) = vars.remove(i);
            match setup(&vars) {
                OidcSetup::Incomplete(missing) => assert_eq!(missing, [gone]),
                _ => panic!("without {gone} this must be reported as incomplete"),
            }
        }
        let mut vars = FULL.to_vec();
        vars[3].1 = "soc.example.com/cb";
        assert!(matches!(setup(&vars), OidcSetup::Incomplete(_)));
    }

    #[test]
    fn a_full_configuration_maps_groups_and_drops_what_it_cannot_read() {
        let with_map = |map: &str| {
            let mut vars = FULL.to_vec();
            vars.push(("GARMR_OIDC_ROLE_MAP", map));
            match setup(&vars) {
                OidcSetup::Ready(c) => c,
                _ => panic!("fully configured"),
            }
        };
        let cfg = with_map("soc-admins=admin, soc-analysts=analyst");
        assert_eq!(cfg.policy.role_map.get("soc-admins"), Some(&Role::Admin));
        assert_eq!(
            cfg.policy.role_map.get("soc-analysts"),
            Some(&Role::Analyst)
        );
        // The CSRF guard compares this with what the browser sends, which never
        // spells out a default port or an upper-case host.
        assert_eq!(cfg.origin, "https://soc.example.com");
        // An unparseable entry is DROPPED, not defaulted to some role: a typo
        // must lock the door, never open it wider than intended.
        assert!(with_map("soc-admins=wizard").policy.role_map.is_empty());
    }

    // -------------------------------------- through the whole API, end to end --

    /// Go through a whole SSO login → (the callback's response, the session cookie).
    async fn sso_login(srv: &Server, idp: &FakeIdp, role: &str) -> (testkit::Reply, String) {
        let start = srv.get("/auth/oidc/start", &[]).await;
        assert_eq!(start.status, 303, "{}", start.text);
        let login_cookie = start.cookie(LOGIN_COOKIE).expect("the login cookie");
        let location = start.headers["location"].to_str().unwrap();
        let callback = idp.approve(location, "sub-anna", "Anna@Example.com", role);
        let done = srv.get(&callback, &[("cookie", &login_cookie)]).await;
        let session = done.cookie("garmr_session").unwrap_or_default();
        (done, session)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_sso_user_logs_in_with_rs256_and_can_work() {
        // Every link of this chain was broken: RS256 was refused, `groups` was
        // requested and read no matter what, the callback needed the passkey
        // variables, and the session it made answered 403 on the first page.
        let (idp, client) = FakeIdp::start();
        let srv = Server::start(Setup {
            oidc: Some(client),
            ..Default::default()
        })
        .await;

        let anonymous = srv.get("/api/cases", &[]).await;
        assert_eq!(anonymous.status, 401, "SSO alone must close the surface");

        let (done, session) = sso_login(&srv, &idp, "soc-analyst").await;
        assert_eq!(done.status, 200, "{}", done.text);
        // Not a redirect: the browser would follow it without the strict cookie.
        assert!(
            done.text.contains(r#"http-equiv="refresh""#),
            "{}",
            done.text
        );

        let as_anna: &[(&str, &str)] = &[("cookie", &session), ("origin", testkit::ORIGIN)];
        for path in ["/api/cases", "/api/findings", "/api/capabilities"] {
            let r = srv.get(path, as_anna).await;
            assert_eq!(r.status, 200, "{path}: {}", r.text);
        }
        let status = srv.get("/auth/status", as_anna).await.json();
        assert_eq!(status["user"], "anna@example.com");
        assert_eq!(status["method"], "oidc");

        // They can be given a case: listed, and accepted as an assignee. (404 is
        // the case that does not exist; an unknown person is a 400.)
        let who = srv.get("/api/principals", as_anna).await.json();
        assert_eq!(
            who["principals"],
            json!([{"user": "anna@example.com", "role": "analyst"}])
        );
        let assign = |name: &'static str| json!({ "assignee": name });
        let path = "/api/cases/nope/assign";
        let r = srv.post(path, as_anna, &assign("anna@example.com")).await;
        assert_eq!(r.status, 404, "{}", r.text);
        let r = srv.post(path, as_anna, &assign("nobody")).await;
        assert_eq!(r.status, 400, "{}", r.text);

        // An analyst, and no more than that.
        let r = srv.get("/api/setup/status", as_anna).await;
        assert_eq!(r.status, 401);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_callback_opened_in_another_browser_logs_nobody_in() {
        let (idp, client) = FakeIdp::start();
        let srv = Server::start(Setup {
            oidc: Some(client),
            ..Default::default()
        })
        .await;
        let attacker = srv.get("/auth/oidc/start", &[]).await;
        let location = attacker.headers["location"].to_str().unwrap();
        let callback = idp.approve(location, "sub-eve", "eve", "soc-analyst");
        // The victim has no login in progress, or one of their own.
        let r = srv.get(&callback, &[]).await;
        assert_eq!(r.status, 401);
        assert!(r.cookie("garmr_session").is_none());
        let own = srv.get("/auth/oidc/start", &[]).await;
        let own = own.cookie(LOGIN_COOKIE).unwrap();
        let r = srv.get(&callback, &[("cookie", &own)]).await;
        assert_eq!(r.status, 401);
        assert!(r.cookie("garmr_session").is_none());
        // The browser that started it still can, once.
        let theirs = attacker.cookie(LOGIN_COOKIE).unwrap();
        let r = srv.get(&callback, &[("cookie", &theirs)]).await;
        assert_eq!(r.status, 200);
        let again = srv.get(&callback, &[("cookie", &theirs)]).await;
        assert_eq!(again.status, 401, "the callback URL is single use");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_group_without_a_role_gets_no_session() {
        let (idp, client) = FakeIdp::start();
        let srv = Server::start(Setup {
            oidc: Some(client),
            ..Default::default()
        })
        .await;
        let (done, session) = sso_login(&srv, &idp, "all-employees").await;
        assert_eq!(done.status, 401);
        assert!(session.is_empty());
        let who = srv.state.sessions.as_ref().unwrap().federated_principals();
        assert!(who.is_empty(), "and is not offered as an assignee");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_sso_user_cannot_pass_for_the_passkey_user_of_the_same_name() {
        let (idp, client) = FakeIdp::start();
        let srv = Server::start(Setup {
            oidc: Some(client),
            passkeys: true,
            ..Default::default()
        })
        .await;
        TestKey::registered(&srv.state.store.state, "henrik", Role::Admin);
        let start = srv.get("/auth/oidc/start", &[]).await;
        let location = start.headers["location"].to_str().unwrap();
        let callback = idp.approve(location, "sub-9", "henrik", "soc-analyst");
        let cookie = start.cookie(LOGIN_COOKIE).unwrap();
        let session = srv
            .get(&callback, &[("cookie", &cookie)])
            .await
            .cookie("garmr_session")
            .unwrap();
        let status = srv
            .get("/auth/status", &[("cookie", &session)])
            .await
            .json();
        let name = status["user"].as_str().unwrap();
        assert!(name.starts_with("henrik~"), "{name}");
        assert_eq!(status["role"], "analyst");
    }
}
