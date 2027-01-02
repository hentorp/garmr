// SPDX-FileCopyrightText: 2026 Vetra Automation AB
// SPDX-License-Identifier: AGPL-3.0-only

//! Stateless, expiring, single-use tickets for the login ceremonies that start
//! before anyone has authenticated (a passkey challenge, an SSO redirect).
//!
//! The obvious design, a map of outstanding challenges, hands an anonymous caller
//! a choice of two failures. Unbounded, a loop over the start endpoint grows the
//! daemon's memory. Bounded, a few requests per second keep the map full and lock
//! every real user out of the SIEM. Evicting instead of refusing only moves the
//! victim. There is no per-client limit to fall back on either: garmr sits behind
//! a proxy, so every browser arrives from the same address.
//!
//! So nothing is stored when a ceremony STARTS. The ticket carries its own expiry
//! and purpose under a keyed MAC, and every secret the ceremony needs (the
//! WebAuthn challenge; the OAuth state, nonce and PKCE verifier) is derived from
//! the ticket with that same key. Starting a login costs one hash and no memory,
//! however often it is called.
//!
//! What must be remembered is which tickets were SPENT, and that set can only grow
//! by completing a ceremony: a verified passkey signature, or a code the identity
//! provider accepted. An anonymous caller cannot add to it.
//!
//! The key is drawn at process start and never persisted, so a restart voids the
//! tickets in flight. That is what keeps single use true across a restart, when
//! the spent set is gone too.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// What a ticket was issued for. Bound into the MAC, so a ticket from one ceremony
/// can never finish another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(super) enum Purpose {
    /// An admin registering a passkey.
    Register = 1,
    /// A passkey login.
    Login = 2,
    /// A colleague registering a passkey through an enrolment link.
    Enrol = 3,
    /// An SSO login at the identity provider.
    Sso = 4,
}

const RAW_LEN: usize = 1 + 8 + 16;

/// A ticket whose MAC and expiry have been checked (or that was just issued).
#[derive(Clone, Copy)]
pub(super) struct Ticket {
    /// `purpose | expiry | nonce`, exactly the bytes the MAC covers.
    raw: [u8; RAW_LEN],
}

impl Ticket {
    fn purpose(&self) -> u8 {
        self.raw[0]
    }
    fn expires(&self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.raw[1..9]);
        u64::from_be_bytes(b)
    }
    fn nonce(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.raw[9..]);
        b
    }
}

/// Issues, checks and retires tickets.
pub(super) struct TicketOffice {
    key: [u8; 32],
    /// Expiries count from here rather than from the wall clock, so a clock step
    /// can neither revive an old ticket nor void every fresh one.
    born: Instant,
    ttl: Duration,
    spent: Mutex<HashMap<[u8; 16], u64>>,
}

impl TicketOffice {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            key: super::session::rand32(),
            born: Instant::now(),
            ttl,
            spent: Mutex::new(HashMap::new()),
        }
    }

    fn now(&self) -> u64 {
        self.born.elapsed().as_secs()
    }

    pub(super) fn issue(&self, purpose: Purpose) -> Ticket {
        self.issue_at(purpose, self.now())
    }

    fn issue_at(&self, purpose: Purpose, now: u64) -> Ticket {
        let mut raw = [0u8; RAW_LEN];
        raw[0] = purpose as u8;
        raw[1..9].copy_from_slice(&(now + self.ttl.as_secs()).to_be_bytes());
        raw[9..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        Ticket { raw }
    }

    /// A secret tied to this ticket. `label` separates the uses: two labels give
    /// unrelated values, and neither reveals the other or the key.
    fn derive(&self, label: &str, t: &Ticket) -> blake3::Hash {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        // Length-prefixed, so no label can run into the ticket bytes.
        h.update(&[label.len() as u8]);
        h.update(label.as_bytes());
        h.update(&t.raw);
        h.finalize()
    }

    /// [`derive`](Self::derive) rendered for a URL, a header or JSON: 43 characters
    /// of base64url, which is also exactly the length a PKCE verifier needs.
    pub(super) fn secret(&self, label: &str, t: &Ticket) -> String {
        B64.encode(self.derive(label, t).as_bytes())
    }

    /// Does `presented` equal [`secret`](Self::secret)? Compared in constant time.
    pub(super) fn matches(&self, label: &str, t: &Ticket, presented: &str) -> bool {
        B64.decode(presented)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .is_some_and(|b| blake3::Hash::from_bytes(b) == self.derive(label, t))
    }

    /// The ticket as the client carries it: its bytes plus their MAC.
    pub(super) fn seal(&self, t: &Ticket) -> String {
        format!("{}.{}", B64.encode(t.raw), self.secret("seal", t))
    }

    /// Check a sealed ticket: ours, for this purpose, and not expired. Does NOT
    /// spend it, so a ceremony that fails halfway can be retried.
    pub(super) fn open(&self, sealed: &str, want: Purpose) -> Option<Ticket> {
        self.open_at(sealed, want, self.now())
    }

    fn open_at(&self, sealed: &str, want: Purpose, now: u64) -> Option<Ticket> {
        let (raw, mac) = sealed.split_once('.')?;
        let raw: [u8; RAW_LEN] = B64.decode(raw).ok()?.try_into().ok()?;
        let t = Ticket { raw };
        (self.matches("seal", &t, mac) && t.purpose() == want as u8 && t.expires() > now)
            .then_some(t)
    }

    /// Spend a ticket. `false` means it was already spent, and the caller must
    /// refuse.
    ///
    /// Call this only once the caller has PROVEN something (a signature verified,
    /// an authorization code accepted). That is what keeps the set out of an
    /// anonymous caller's reach, and it costs nothing: a ceremony that failed its
    /// proof fails it again on a retry.
    pub(super) fn spend(&self, t: &Ticket) -> bool {
        self.spend_at(t, self.now())
    }

    fn spend_at(&self, t: &Ticket, now: u64) -> bool {
        let mut spent = self.spent.lock().unwrap_or_else(|e| e.into_inner());
        // An expired ticket is refused by `open`, so it need not be remembered.
        spent.retain(|_, exp| *exp > now);
        spent.insert(t.nonce(), t.expires()).is_none()
    }

    #[cfg(test)]
    pub(super) fn remembered(&self) -> usize {
        self.spent.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn office() -> TicketOffice {
        TicketOffice::new(Duration::from_secs(300))
    }

    #[test]
    fn a_flood_of_starts_holds_no_memory_and_locks_nobody_out() {
        // The lock-out this replaces: 256 outstanding logins, refused beyond that,
        // so one client at a few requests per second kept everyone else out.
        let o = office();
        let real = o.seal(&o.issue(Purpose::Login));
        for _ in 0..10_000 {
            o.issue(Purpose::Login);
        }
        assert_eq!(o.remembered(), 0, "starting a login must store nothing");
        assert!(
            o.open(&real, Purpose::Login).is_some(),
            "a real user's login survives the flood"
        );
    }

    #[test]
    fn a_ticket_is_single_use() {
        let o = office();
        let t = o.issue(Purpose::Login);
        assert!(o.spend(&t));
        assert!(!o.spend(&t), "the same ticket must not complete twice");
    }

    #[test]
    fn a_ticket_only_finishes_the_ceremony_it_started() {
        // Otherwise a public login challenge could be used to register a passkey.
        let o = office();
        let sealed = o.seal(&o.issue(Purpose::Login));
        for other in [Purpose::Register, Purpose::Enrol, Purpose::Sso] {
            assert!(o.open(&sealed, other).is_none(), "{other:?}");
        }
    }

    #[test]
    fn an_expired_ticket_is_refused_and_forgotten() {
        let o = office();
        let t = o.issue_at(Purpose::Login, 0);
        let sealed = o.seal(&t);
        assert!(o.open_at(&sealed, Purpose::Login, 299).is_some());
        assert!(o.open_at(&sealed, Purpose::Login, 300).is_none());
        // The spent set must not keep entries nobody can replay.
        assert!(o.spend_at(&t, 10));
        assert_eq!(o.remembered(), 1);
        o.spend_at(&o.issue_at(Purpose::Login, 400), 400);
        assert_eq!(o.remembered(), 1, "the expired entry is gone");
    }

    #[test]
    fn a_forged_or_altered_ticket_is_refused() {
        let o = office();
        let sealed = o.seal(&o.issue(Purpose::Login));
        let (raw, mac) = sealed.split_once('.').unwrap();
        // A later expiry, keeping the MAC.
        let mut bytes = B64.decode(raw).unwrap();
        bytes[1] = 0x7f;
        let forged = format!("{}.{mac}", B64.encode(&bytes));
        assert!(o.open(&forged, Purpose::Login).is_none());
        // Another process's key: this is also what a restart does.
        assert!(office().open(&sealed, Purpose::Login).is_none());
        for junk in ["", ".", "abc", "abc.def"] {
            assert!(o.open(junk, Purpose::Login).is_none(), "{junk:?}");
        }
    }

    #[test]
    fn derived_secrets_differ_by_label_and_by_ticket() {
        // The OAuth state is public (it travels in a URL). It must not reveal the
        // PKCE verifier derived from the same ticket.
        let o = office();
        let t = o.issue(Purpose::Sso);
        assert_ne!(o.secret("state", &t), o.secret("verifier", &t));
        assert_ne!(
            o.secret("state", &t),
            o.secret("state", &o.issue(Purpose::Sso))
        );
        assert!(o.matches("state", &t, &o.secret("state", &t)));
        assert!(!o.matches("state", &t, &o.secret("verifier", &t)));
    }
}
