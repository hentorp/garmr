// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! What the API tests share: the whole API over a throwaway store, a software
//! authenticator, and an identity provider that signs with an RSA key.
//!
//! The server is the production router with every layer on it, handed real requests
//! in-process, so no port is opened and no client is built. The holes these tests
//! exist for were never in a function; they were in which layer got mounted and
//! which handler asked what, and only a request can see that.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Method, Request};
use base64::Engine;
use garmr_core::{AuthRegistry, Config, Role};
use num_bigint::BigUint;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use super::oidc::{OidcClient, OidcConfig};
use super::passkey::{self, StoredCred, Webauthn};
use super::serve::{build_router, RouterOpts};
use super::ApiState;

pub(super) const RP: &str = "garmr.test";
pub(super) const ORIGIN: &str = "https://garmr.test";

pub(super) fn b64(b: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A directory of its own for each caller. Kept until the temp dir is cleaned: the
/// store holds files open for as long as the test's server runs.
pub(super) fn temp_dir() -> PathBuf {
    tempfile::Builder::new()
        .prefix("garmr-api-test-")
        .tempdir()
        .unwrap()
        .keep()
}

pub(super) fn temp_state() -> garmr_store::StateStore {
    garmr_store::StateStore::open(&temp_dir().join("state.redb")).unwrap()
}

/// The process-wide audit ledger, in a temp dir. Shared by every test in the
/// binary, as the daemon shares it, so count only records nobody else writes.
pub(super) fn ledger() -> Arc<garmr_audit::AuditLedger> {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let cfg = garmr_core::AuditConfig {
        dir: DIR.get_or_init(temp_dir).clone(),
        ..Default::default()
    };
    crate::audit::ensure_init(&cfg).unwrap().unwrap()
}

/// The ledger records that mention every one of `needles`.
pub(super) fn ledger_records(needles: &[&str]) -> Vec<String> {
    fn walk(dir: &std::path::Path, out: &mut String) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.path().is_dir() {
                walk(&e.path(), out);
            } else if let Ok(text) = std::fs::read_to_string(e.path()) {
                out.push_str(&text);
                out.push('\n');
            }
        }
    }
    let mut all = String::new();
    walk(ledger().dir(), &mut all);
    all.lines()
        .filter(|l| needles.iter().all(|n| l.contains(n)))
        .map(str::to_string)
        .collect()
}

// ------------------------------------------------------------- authenticator --

/// A software authenticator holding one ES256 key.
pub(super) struct TestKey {
    cred_id: [u8; 16],
    sk: SigningKey,
    signatures: std::cell::Cell<u32>,
}

impl TestKey {
    pub(super) fn new() -> Self {
        Self {
            cred_id: *uuid::Uuid::new_v4().as_bytes(),
            sk: SigningKey::from_slice(&super::session::rand32()).unwrap(),
            signatures: std::cell::Cell::new(0),
        }
    }

    /// A key already stored for `user`.
    pub(super) fn registered(state: &garmr_store::StateStore, user: &str, role: Role) -> Self {
        let key = Self::new();
        let reg = passkey::parse_registration(&key.attestation_object(RP), RP).unwrap();
        let cred = StoredCred::new(reg, user.into(), role, "test key".into());
        passkey::add_cred(state, cred, |_, _| Ok(())).unwrap();
        key
    }

    pub(super) fn id(&self) -> String {
        b64(self.cred_id)
    }

    pub(super) fn key_ref(&self) -> String {
        passkey::key_ref(&self.id())
    }

    /// Delete the stored key, as a revocation does.
    pub(super) fn remove(&self, state: &garmr_store::StateStore) {
        let mut creds = passkey::load_creds(state).unwrap();
        creds.retain(|c| c.id != self.id());
        passkey::save_creds(state, &creds).unwrap();
    }

    fn attestation_object(&self, rp: &str) -> Vec<u8> {
        use ciborium::value::Value as Cbor;
        use p256::elliptic_curve::sec1::ToSec1Point;
        let int = |i: i64| Cbor::Integer(i.into());
        let point = self.sk.verifying_key().as_affine().to_sec1_point(false);
        let cose = Cbor::Map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), Cbor::Bytes(point.x().unwrap().to_vec())),
            (int(-3), Cbor::Bytes(point.y().unwrap().to_vec())),
        ]);
        let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
        auth.push(0x45); // user present, user verified, attested data
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0; 16]);
        auth.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&self.cred_id);
        ciborium::into_writer(&cose, &mut auth).unwrap();
        let mut out = Vec::new();
        let obj = Cbor::Map(vec![(Cbor::Text("authData".into()), Cbor::Bytes(auth))]);
        ciborium::into_writer(&obj, &mut out).unwrap();
        out
    }

    /// Answer a registration challenge, as navigator.credentials.create would.
    pub(super) fn attest(&self, options: &Value, origin: &str, rp: &str) -> Value {
        let client = json!({
            "type": "webauthn.create",
            "challenge": options["publicKey"]["challenge"],
            "origin": origin,
        });
        json!({
            "ceremony_id": options["ceremony_id"],
            "response": {
                "clientDataJSON": b64(client.to_string()),
                "attestationObject": b64(self.attestation_object(rp)),
            },
        })
    }

    /// Answer a login challenge, as navigator.credentials.get would.
    pub(super) fn assert(&self, options: &Value) -> Value {
        let client = json!({
            "type": "webauthn.get",
            "challenge": options["publicKey"]["challenge"],
            "origin": ORIGIN,
        })
        .to_string();
        self.signatures.set(self.signatures.get() + 1);
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x05); // user present, user verified
        auth.extend_from_slice(&self.signatures.get().to_be_bytes());
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let sig: Signature = self.sk.sign(&signed);
        json!({
            "ceremony_id": options["ceremony_id"],
            "id": self.id(),
            "response": {
                "clientDataJSON": b64(&client),
                "authenticatorData": b64(&auth),
                "signature": b64(sig.to_der().as_bytes()),
            },
        })
    }
}

// -------------------------------------------------------------- RSA signing --

/// An RSA signing key made at run time, so that no private key sits in the
/// repository for a secret scanner (or a reader) to trip over.
pub(super) struct RsaKey {
    pair: ring::signature::RsaKeyPair,
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

impl RsaKey {
    /// One 2048-bit key per test binary; finding two primes is the slow part.
    pub(super) fn shared() -> &'static Self {
        static KEY: OnceLock<RsaKey> = OnceLock::new();
        KEY.get_or_init(Self::generate)
    }

    fn generate() -> Self {
        let (p, q) = (Self::prime(), Self::prime());
        let (p, q) = if p > q { (p, q) } else { (q, p) };
        let one = BigUint::from(1u8);
        let (p1, q1) = (&p - &one, &q - &one);
        let (n, e) = (&p * &q, BigUint::from(65_537u32));
        let d = e.modinv(&(&p1 * &q1)).expect("e is coprime to phi");
        let part = |v: BigUint| v.to_bytes_be();
        let public = ring::signature::RsaPublicKeyComponents {
            n: part(n.clone()),
            e: part(e),
        };
        let pair = ring::signature::RsaKeyPair::from_components(&ring::rsa::KeyPairComponents {
            public_key: public,
            dP: part(&d % &p1),
            dQ: part(&d % &q1),
            qInv: part(q.modinv(&p).unwrap()),
            p: part(p),
            q: part(q),
            d: part(d),
        })
        .expect("ring checks that the parts belong together");
        Self {
            pair,
            n: part(n),
            e: vec![1, 0, 1],
        }
    }

    /// A random 1024-bit prime with its two top bits set, so that the product of
    /// two of them is a full 2048 bits. A Fermat test is enough for a number nobody
    /// chose to fool it.
    fn prime() -> BigUint {
        let mut bytes: Vec<u8> = (0..4).flat_map(|_| super::session::rand32()).collect();
        bytes[0] |= 0xc0;
        bytes[127] |= 1;
        let mut c = BigUint::from_bytes_be(&bytes);
        let (one, two) = (BigUint::from(1u8), BigUint::from(2u8));
        let small: Vec<u32> = (3u32..2000)
            .step_by(2)
            .filter(|n| (3..*n).take_while(|d| d * d <= *n).all(|d| n % d != 0))
            .collect();
        loop {
            let sieved = small.iter().all(|s| &c % *s != BigUint::ZERO);
            // e must be coprime to p-1 as well, or there is no private exponent.
            if sieved && &c % 65_537u32 != one && two.modpow(&(&c - &one), &c) == one {
                return c;
            }
            c += &two;
        }
    }

    /// A compact JWS over `payload`, with whatever header the test wants to claim.
    pub(super) fn jws(&self, header: &Value, payload: &Value) -> String {
        let signed = format!("{}.{}", b64(header.to_string()), b64(payload.to_string()));
        let mut sig = vec![0u8; self.pair.public().modulus_len()];
        self.pair
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                signed.as_bytes(),
                &mut sig,
            )
            .unwrap();
        format!("{signed}.{}", b64(sig))
    }
}

// -------------------------------------------------------------------- server --

/// A minimal working config over its own directory.
pub(super) fn config() -> Config {
    let mut cfg: Config =
        toml::from_str(include_str!("../../../../garmr.example.toml")).expect("the example config");
    let dir = temp_dir();
    cfg.store.warehouse_dir = dir.join("warehouse");
    cfg.store.search_dir = dir.join("search");
    cfg.store.state_db = dir.join("state.redb");
    cfg.ingest.api_bind = None;
    cfg
}

/// The login methods a test deployment has.
#[derive(Default)]
pub(super) struct Setup {
    /// `(user, role, token)`.
    pub tokens: Vec<(&'static str, Role, &'static str)>,
    pub passkeys: bool,
    pub oidc: Option<OidcClient>,
    pub read_only: bool,
    /// What this deployment sets in its configuration file.
    pub configure: Option<fn(&mut Config)>,
}

/// The API, ready for requests.
pub(super) struct Server {
    pub state: ApiState,
    app: axum::Router,
}

impl Server {
    pub(super) async fn start(setup: Setup) -> Self {
        let mut cfg = config();
        if let Some(configure) = setup.configure {
            configure(&mut cfg);
        }
        // A writer creates the search index; the API only ever reads it.
        let store = garmr_store::Store::open_writable(&cfg).await.unwrap();
        let mut auth = AuthRegistry::new();
        for (user, role, token) in &setup.tokens {
            auth.add(*user, *role, *token);
        }
        let webauthn = setup.passkeys.then(|| Webauthn::for_test(RP));
        let oidc = setup.oidc.map(Arc::new);
        let sessions =
            super::session::Sessions::new(&store.state, webauthn.is_some(), oidc.is_some())
                .unwrap();
        let creds = super::credentials::CredentialStore::new(&store).unwrap();
        let posture = super::auth::AuthPosture::of(&auth, &creds, sessions.is_some());
        let state = ApiState {
            tree_sizes: Default::default(),
            graph_cache: Arc::new(garmr_graph::GraphCache::new(300, 72, 1000, vec![])),
            search_permits: Arc::new(tokio::sync::Semaphore::new(1)),
            store,
            cfg,
            auth: Arc::new(auth),
            creds,
            oidc,
            webauthn,
            sessions,
            posture,
            audit: Some(ledger()),
            audit_health: Default::default(),
            app_audit: None,
            read_only: setup.read_only,
            live_rules: None,
            rank_history: Default::default(),
            #[cfg(feature = "semantic")]
            semantic: None,
        };
        let app = build_router(
            state.clone(),
            RouterOpts {
                read_only: setup.read_only,
                ui_dir: None,
            },
        );
        Self { state, app }
    }

    pub(super) async fn get(&self, path: &str, headers: &[(&str, &str)]) -> Reply {
        self.send(Method::GET, path, headers, Body::empty()).await
    }

    pub(super) async fn post(&self, path: &str, headers: &[(&str, &str)], body: &Value) -> Reply {
        let mut h = vec![("content-type", "application/json")];
        h.extend(headers);
        self.send(Method::POST, path, &h, body.to_string().into())
            .await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Body,
    ) -> Reply {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        // On a task of its own, as the server would: two requests made at once then
        // really do run at once.
        let answer = tokio::spawn(self.app.clone().oneshot(req.body(body).unwrap()));
        let (parts, body) = answer.await.unwrap().unwrap().into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: parts.status.as_u16(),
            headers: parts.headers,
            text: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    /// Log in with a passkey → the Cookie header to send from then on.
    pub(super) async fn login(&self, key: &TestKey) -> String {
        let options = self.get("/auth/passkey/login/start", &[]).await;
        let r = self
            .post(
                "/auth/passkey/login/finish",
                &[],
                &key.assert(&options.json()),
            )
            .await;
        assert_eq!(r.status, 200, "passkey login: {}", r.text);
        r.cookie("garmr_session").expect("a session cookie")
    }
}

/// A response, read to the end.
pub(super) struct Reply {
    pub status: u16,
    pub headers: axum::http::HeaderMap,
    pub text: String,
}

impl Reply {
    pub(super) fn json(&self) -> Value {
        serde_json::from_str(&self.text)
            .unwrap_or_else(|e| panic!("{e}: {} {}", self.status, self.text))
    }

    /// `name=value` for a cookie this response sets, ready for a Cookie header.
    pub(super) fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok()?.split(';').next())
            .find(|c| {
                c.strip_prefix(name)
                    .and_then(|r| r.strip_prefix('='))
                    .is_some_and(|v| !v.is_empty())
            })
            .map(str::to_string)
    }
}

// --------------------------------------------------------- identity provider --

pub(super) const ISSUER: &str = "https://login.idp.test/tenant/v2.0";

/// An identity provider shaped like Microsoft Entra ID: RS256, no `groups` scope,
/// endpoints beside the issuer path, and app roles in the `roles` claim.
pub(super) struct FakeIdp {
    /// `code → (claims, PKCE challenge)` for the logins it has approved.
    codes: std::sync::Mutex<std::collections::HashMap<String, (Value, String)>>,
}

impl FakeIdp {
    pub(super) fn start() -> (Arc<Self>, OidcClient) {
        let idp = Arc::new(Self {
            codes: Default::default(),
        });
        let cfg = OidcConfig::for_test(ISSUER, "roles", &[("soc-analyst", Role::Analyst)]);
        let answer = idp.clone();
        let client = OidcClient::stubbed(cfg, Arc::new(move |url, form| answer.answer(url, form)));
        (idp, client)
    }

    fn answer(&self, url: &str, form: Option<&[(&str, &str)]>) -> (u16, Vec<u8>) {
        let key = RsaKey::shared();
        let body = match (url.rsplit('/').next().unwrap(), form) {
            ("openid-configuration", None) => json!({
                "issuer": ISSUER,
                "authorization_endpoint": "https://login.idp.test/tenant/oauth2/v2.0/authorize",
                "token_endpoint": "https://login.idp.test/tenant/oauth2/v2.0/token",
                "jwks_uri": "https://login.idp.test/tenant/discovery/v2.0/keys",
                "scopes_supported": ["openid", "profile", "email", "offline_access"],
                "id_token_signing_alg_values_supported": ["RS256"],
            }),
            ("keys", None) => json!({"keys": [
                {"kty": "RSA", "use": "sig", "kid": "rsa-1", "n": b64(&key.n), "e": b64(&key.e)},
            ]}),
            ("token", Some(form)) => {
                let field = |k: &str| form.iter().find(|(n, _)| *n == k).map_or("", |(_, v)| *v);
                // Single use, and only for whoever holds the PKCE verifier.
                let Some((claims, challenge)) = self.codes.lock().unwrap().remove(field("code"))
                else {
                    return (400, br#"{"error":"invalid_grant"}"#.to_vec());
                };
                if super::oidc::s256_challenge(field("code_verifier")) != challenge {
                    return (400, br#"{"error":"invalid_grant"}"#.to_vec());
                }
                json!({"id_token": key.jws(&json!({"alg": "RS256", "kid": "rsa-1"}), &claims)})
            }
            _ => return (404, Vec::new()),
        };
        (200, body.to_string().into_bytes())
    }

    /// The person logs in at the provider's page → the path of the callback their
    /// browser is then sent to.
    pub(super) fn approve(&self, location: &str, subject: &str, name: &str, role: &str) -> String {
        let url = reqwest::Url::parse(location).unwrap();
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert!(
            !q["scope"].split(' ').any(|s| s == "groups"),
            "a scope this provider does not know is an error page: {}",
            q["scope"]
        );
        let code = uuid::Uuid::new_v4().to_string();
        let claims = json!({
            "iss": ISSUER,
            "sub": subject,
            "aud": q["client_id"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nonce": q["nonce"],
            "preferred_username": name,
            "roles": [role],
        });
        self.codes
            .lock()
            .unwrap()
            .insert(code.clone(), (claims, q["code_challenge"].clone()));
        format!("/auth/oidc/callback?code={code}&state={}", q["state"])
    }
}
