//! Email one-time code condition.
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use subtle::ConstantTimeEq;
use wardens_protocol::ElectionId;
use zeroize::Zeroizing;

use crate::allowlist::normalize_identifier;
use crate::condition::{Clock, Condition, Denied, Grant, Identity};

/// Delivers a one-time code to an address.
pub trait EmailSender: Send + Sync {
    /// Sends `code` to `to`. The error text must not contain the code.
    fn send(&self, to: &str, code: &str) -> Result<(), String>;
}

/// Settings of [`EmailOtp`]. [`EmailOtp::new`] clamps out-of-range values: `code_digits` to
/// `6..=9`, `max_sends` and `max_tries` to at least 1, and a zero `ttl` becomes 10 minutes and
/// a zero `send_window` one hour.
#[derive(Clone, Debug)]
pub struct OtpConfig {
    /// Digits per code, `6..=9`.
    pub code_digits: u32,
    /// How long a code is valid.
    pub ttl: Duration,
    /// Minimum time between two sends to one address.
    pub cooldown: Duration,
    /// Codes that may be sent to one address within `send_window`.
    pub max_sends: u32,
    /// Sliding window of the `max_sends` cap.
    pub send_window: Duration,
    /// Tries allowed per code.
    pub max_tries: u32,
}

const DEFAULT_TTL: Duration = Duration::from_secs(600);
const DEFAULT_SEND_WINDOW: Duration = Duration::from_secs(3600);
/// Phantom entries kept for unlisted addresses (see `EmailOtp::send_code`).
const MAX_UNLISTED: usize = 10_000;

impl Default for OtpConfig {
    fn default() -> Self {
        OtpConfig {
            code_digits: 8,
            ttl: DEFAULT_TTL,
            cooldown: Duration::from_secs(60),
            max_sends: 5,
            send_window: DEFAULT_SEND_WINDOW,
            max_tries: 3,
        }
    }
}

impl OtpConfig {
    fn clamped(mut self) -> OtpConfig {
        self.code_digits = self.code_digits.clamp(6, 9);
        self.max_sends = self.max_sends.max(1);
        self.max_tries = self.max_tries.max(1);
        if self.ttl.is_zero() {
            self.ttl = DEFAULT_TTL;
        }
        if self.send_window.is_zero() {
            self.send_window = DEFAULT_SEND_WINDOW;
        }
        self
    }
}

/// Draws `digits` (at most 19) zero-padded decimal digits by rejection sampling over `u64`, so
/// there is no modulo bias.
pub(crate) fn draw_code<R: rand_core::CryptoRng + ?Sized>(
    rng: &mut R,
    digits: u32,
) -> Zeroizing<String> {
    let m = 10u64.saturating_pow(digits.min(19));
    let limit = u64::MAX - (u64::MAX % m);
    loop {
        let x = rng.next_u64();
        if x < limit {
            return Zeroizing::new(format!("{:0width$}", x % m, width = digits as usize));
        }
    }
}

struct Pending {
    code: Zeroizing<String>,
    expires: Duration,
    tries_left: u32,
    seq: u64,
    /// False until `sender.send` returned Ok; `check` ignores the code until then.
    delivered: bool,
    /// Matched by `check`; `restore` can undo it after a store failure.
    consumed: bool,
}

struct Entry {
    pending: Option<Pending>,
    /// Send times inside the sliding window.
    sends: VecDeque<Duration>,
    last_sent: Option<Duration>,
    /// False for a phantom entry of an unlisted address.
    listed: bool,
}

#[derive(Default)]
struct State {
    entries: HashMap<String, Entry>,
    next_seq: u64,
    unlisted: usize,
}

type Eligible = Box<dyn Fn(&str) -> Option<u64> + Send + Sync>;

/// One-time code sent by email, for one election.
///
/// Counters live in memory; a restart drops pending codes and counters.
pub struct EmailOtp {
    eid: ElectionId,
    eligible: Eligible,
    sender: Box<dyn EmailSender>,
    config: OtpConfig,
    clock: Box<dyn Clock>,
    state: Mutex<State>,
}

impl EmailOtp {
    /// `eligible` maps a normalized (trimmed, lowercased) address to its weight; an
    /// `Allowlist` provides it through `weight_of`.
    pub fn new(
        eid: ElectionId,
        eligible: impl Fn(&str) -> Option<u64> + Send + Sync + 'static,
        sender: impl EmailSender + 'static,
        config: OtpConfig,
        clock: impl Clock + 'static,
    ) -> EmailOtp {
        EmailOtp {
            eid,
            eligible: Box::new(eligible),
            sender: Box::new(sender),
            config: config.clamped(),
            clock: Box::new(clock),
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sends a fresh code to an eligible address, replacing any pending one. An unlisted address
    /// gets the same answers, counters and expiry from a phantom entry but no email, so neither
    /// `send_code` nor `check` tells listed from unlisted (SPEC section 12.5).
    pub fn send_code(&self, email: &str) -> Result<(), Denied> {
        let email = normalize_identifier(email, true).ok_or(Denied::NotEligible)?;
        let listed = (self.eligible)(&email).is_some();
        let now = self.clock.now();
        let (code, seq, prev_last_sent) = {
            let mut st = self.lock();
            if !listed && !st.entries.contains_key(&email) {
                if st.unlisted >= MAX_UNLISTED {
                    // Only a phantom that equals a fresh entry may go; with none, answer as a
                    // listed address at its cap would (SPEC section 12.5).
                    let window = self.config.send_window;
                    let victim = st
                        .entries
                        .iter()
                        .filter(|(_, e)| {
                            !e.listed
                                && e.last_sent.is_none_or(|t| t.saturating_add(window) <= now)
                                && e.pending.as_ref().is_none_or(|p| now >= p.expires)
                        })
                        .min_by_key(|(_, e)| e.last_sent)
                        .map(|(k, _)| k.clone());
                    let Some(k) = victim else {
                        return Err(Denied::TooManyAttempts);
                    };
                    st.entries.remove(&k);
                    st.unlisted -= 1;
                }
                st.unlisted += 1;
            }
            let entry = st.entries.entry(email.clone()).or_insert_with(|| Entry {
                pending: None,
                sends: VecDeque::new(),
                last_sent: None,
                listed,
            });
            if let Some(last) = entry.last_sent {
                let ready = last.saturating_add(self.config.cooldown);
                if now < ready {
                    return Err(Denied::RateLimited {
                        retry_after: ready.saturating_sub(now),
                    });
                }
            }
            while entry
                .sends
                .front()
                .is_some_and(|t| t.saturating_add(self.config.send_window) <= now)
            {
                entry.sends.pop_front();
            }
            if entry.sends.len() >= self.config.max_sends as usize {
                return Err(Denied::TooManyAttempts);
            }
            let code = draw_code(&mut wardens_crypto::os_rng(), self.config.code_digits);
            let prev_last_sent = entry.last_sent;
            entry.sends.push_back(now);
            entry.last_sent = Some(now);
            entry.pending = None;
            let seq = st.next_seq;
            st.next_seq = seq.wrapping_add(1);
            if let Some(entry) = st.entries.get_mut(&email) {
                entry.pending = Some(Pending {
                    code: code.clone(),
                    expires: now.saturating_add(self.config.ttl),
                    tries_left: self.config.max_tries,
                    seq,
                    delivered: !listed,
                    consumed: false,
                });
            }
            (code, seq, prev_last_sent)
        };
        if !listed {
            return Ok(());
        }
        match self.sender.send(&email, &code) {
            Ok(()) => {
                let mut st = self.lock();
                if let Some(p) = st.entries.get_mut(&email).and_then(|e| e.pending.as_mut())
                    && p.seq == seq
                {
                    p.delivered = true;
                }
                Ok(())
            }
            Err(err) => {
                let mut st = self.lock();
                if let Some(entry) = st.entries.get_mut(&email) {
                    entry.sends.pop_back();
                    if entry.pending.as_ref().is_some_and(|p| p.seq == seq) {
                        entry.pending = None;
                        entry.last_sent = prev_last_sent;
                    }
                }
                Err(Denied::Other(err))
            }
        }
    }

    /// Operator unlock: clears the send count, the cooldown and the pending code of an address.
    pub fn reset(&self, email: &str) {
        if let Some(email) = normalize_identifier(email, true) {
            let mut st = self.lock();
            if st.entries.remove(&email).is_some_and(|e| !e.listed) {
                st.unlisted -= 1;
            }
        }
    }
}

impl Condition for EmailOtp {
    type Proof = (String, String);

    fn check(&self, eid: &ElectionId, proof: &(String, String)) -> Result<Grant, Denied> {
        if *eid != self.eid {
            return Err(Denied::NotEligible);
        }
        let email = normalize_identifier(&proof.0, true).ok_or(Denied::NotEligible)?;
        let weight = (self.eligible)(&email);
        let submitted = proof.1.trim_ascii();
        let well_formed = submitted.len() == self.config.code_digits as usize
            && submitted.bytes().all(|b| b.is_ascii_digit());
        let now = self.clock.now();
        let mut st = self.lock();
        let entry = st.entries.get_mut(&email).ok_or(Denied::BadProof)?;
        let pending = entry
            .pending
            .as_mut()
            .filter(|p| p.delivered && !p.consumed)
            .ok_or(Denied::BadProof)?;
        if now >= pending.expires {
            entry.pending = None;
            return Err(Denied::Expired);
        }
        pending.tries_left = pending.tries_left.saturating_sub(1);
        let matches =
            well_formed && bool::from(pending.code.as_bytes().ct_eq(submitted.as_bytes()));
        if let (true, Some(weight)) = (matches, weight) {
            pending.consumed = true;
            return Ok(Grant {
                identity: Identity::new(email.into_bytes()),
                weight,
            });
        }
        if pending.tries_left == 0 {
            entry.pending = None;
            return Err(Denied::TooManyAttempts);
        }
        Err(Denied::BadProof)
    }

    fn restore(&self, eid: &ElectionId, proof: &(String, String)) {
        let Some(email) = normalize_identifier(&proof.0, true) else {
            return;
        };
        let submitted = proof.1.trim_ascii();
        let mut st = self.lock();
        if let Some(p) = st.entries.get_mut(&email).and_then(|e| e.pending.as_mut())
            && *eid == self.eid
            && p.consumed
            && bool::from(p.code.as_bytes().ct_eq(submitted.as_bytes()))
        {
            p.consumed = false;
            p.tries_left = p.tries_left.max(1);
        }
    }
}

/// Records `(to, code)` instead of sending. For tests: it exists to expose codes. Clones share
/// one record. Deliberately has no `Debug`.
#[derive(Clone, Default)]
pub struct CapturingSender {
    inner: Arc<Mutex<Captured>>,
}

#[derive(Default)]
struct Captured {
    sent: Vec<(String, String)>,
    fail: bool,
}

impl CapturingSender {
    pub fn new() -> CapturingSender {
        CapturingSender::default()
    }

    /// Everything delivered so far, oldest first.
    pub fn sent(&self) -> Vec<(String, String)> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .sent
            .clone()
    }

    /// Makes later sends fail (or succeed again).
    pub fn set_fail(&self, fail: bool) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).fail = fail;
    }
}

impl EmailSender for CapturingSender {
    fn send(&self, to: &str, code: &str) -> Result<(), String> {
        let mut c = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if c.fail {
            return Err("sender failed".to_owned());
        }
        c.sent.push((to.to_owned(), code.to_owned()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::Allowlist;
    use wardens_protocol::VoterId;

    use crate::condition::ManualClock;
    use crate::credential::CspSigningKey;
    use crate::issuer::{Bound, IssuanceStore, IssueError, Issuer, MemoryStore, StoreError};
    use rand_core::{TryCryptoRng, TryRng};
    use std::convert::Infallible;

    const EID: ElectionId = [0x11; 32];
    const V1: VoterId = [0x21; 32];
    const V2: VoterId = [0x22; 32];
    const ALICE: &str = "alice@example.org";

    fn setup_with(config: OtpConfig) -> (EmailOtp, CapturingSender, ManualClock) {
        let list = Allowlist::from_csv(EID, "alice@example.org,7\nbob@example.org\n").unwrap();
        let sender = CapturingSender::new();
        let clock = ManualClock::new();
        let otp = EmailOtp::new(
            EID,
            move |e| list.weight_of(e),
            sender.clone(),
            config,
            clock.clone(),
        );
        (otp, sender, clock)
    }

    fn setup() -> (EmailOtp, CapturingSender, ManualClock) {
        setup_with(OtpConfig::default())
    }

    fn proof(email: &str, code: &str) -> (String, String) {
        (email.to_owned(), code.to_owned())
    }

    fn last_code(s: &CapturingSender) -> String {
        s.sent().last().unwrap().1.clone()
    }

    fn wrong(code: &str) -> String {
        if code == "0".repeat(code.len()) {
            "1".repeat(code.len())
        } else {
            "0".repeat(code.len())
        }
    }

    #[test]
    fn success_with_normalized_identity_and_weight() {
        let (otp, sender, _) = setup();
        otp.send_code("  Alice@Example.ORG ").unwrap();
        let sent = sender.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, ALICE);
        assert_eq!(sent[0].1.len(), 8);
        assert!(sent[0].1.bytes().all(|b| b.is_ascii_digit()));
        let g = otp
            .check(
                &EID,
                &proof("ALICE@example.org", &format!(" {}\n", sent[0].1)),
            )
            .unwrap();
        assert_eq!(g.weight, 7);
        assert_eq!(g.identity.as_bytes(), ALICE.as_bytes());
    }

    #[test]
    fn wrong_code_then_correct() {
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        assert_eq!(
            otp.check(&EID, &proof(ALICE, &wrong(&code))),
            Err(Denied::BadProof)
        );
        assert!(otp.check(&EID, &proof(ALICE, &code)).is_ok());
    }

    #[test]
    fn third_wrong_try_drops_the_code() {
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        let w = wrong(&code);
        assert_eq!(otp.check(&EID, &proof(ALICE, &w)), Err(Denied::BadProof));
        assert_eq!(otp.check(&EID, &proof(ALICE, &w)), Err(Denied::BadProof));
        assert_eq!(
            otp.check(&EID, &proof(ALICE, &w)),
            Err(Denied::TooManyAttempts)
        );
        assert_eq!(otp.check(&EID, &proof(ALICE, &code)), Err(Denied::BadProof));
    }

    #[test]
    fn expiry() {
        let (otp, sender, clock) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        clock.advance(Duration::from_secs(600));
        assert_eq!(otp.check(&EID, &proof(ALICE, &code)), Err(Denied::Expired));
        assert_eq!(otp.check(&EID, &proof(ALICE, &code)), Err(Denied::BadProof));
    }

    #[test]
    fn code_is_single_use() {
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        assert!(otp.check(&EID, &proof(ALICE, &code)).is_ok());
        assert_eq!(otp.check(&EID, &proof(ALICE, &code)), Err(Denied::BadProof));
    }

    #[test]
    fn no_pending_code_is_bad_proof() {
        let (otp, _, _) = setup();
        assert_eq!(
            otp.check(&EID, &proof(ALICE, "12345678")),
            Err(Denied::BadProof)
        );
    }

    #[test]
    fn cooldown() {
        let (otp, sender, clock) = setup();
        otp.send_code(ALICE).unwrap();
        clock.advance(Duration::from_secs(20));
        assert_eq!(
            otp.send_code(ALICE),
            Err(Denied::RateLimited {
                retry_after: Duration::from_secs(40)
            })
        );
        assert_eq!(sender.sent().len(), 1);
        clock.advance(Duration::from_secs(40));
        otp.send_code(ALICE).unwrap();
        assert_eq!(sender.sent().len(), 2);
    }

    #[test]
    fn new_code_replaces_the_old_one() {
        let (otp, sender, clock) = setup();
        otp.send_code(ALICE).unwrap();
        let old = last_code(&sender);
        clock.advance(Duration::from_secs(60));
        otp.send_code(ALICE).unwrap();
        let new = last_code(&sender);
        if old != new {
            assert_eq!(otp.check(&EID, &proof(ALICE, &old)), Err(Denied::BadProof));
        }
        assert!(otp.check(&EID, &proof(ALICE, &new)).is_ok());
    }

    #[test]
    fn send_cap_and_reset() {
        let (otp, sender, clock) = setup();
        for _ in 0..5 {
            otp.send_code(ALICE).unwrap();
            clock.advance(Duration::from_secs(60));
        }
        assert_eq!(otp.send_code(ALICE), Err(Denied::TooManyAttempts));
        assert_eq!(sender.sent().len(), 5);
        otp.reset(" ALICE@example.org ");
        otp.send_code(ALICE).unwrap();
        // reset also cleared the cooldown and the pending code
        otp.reset(ALICE);
        assert_eq!(
            otp.check(&EID, &proof(ALICE, &last_code(&sender))),
            Err(Denied::BadProof)
        );
        otp.send_code(ALICE).unwrap();
        assert_eq!(sender.sent().len(), 7);
    }

    #[test]
    fn ineligible_or_malformed_address() {
        let (otp, sender, _) = setup();
        assert_eq!(otp.send_code("a b@example.org"), Err(Denied::NotEligible));
        assert_eq!(otp.send_code(""), Err(Denied::NotEligible));
        assert_eq!(
            otp.check(&EID, &proof("a b@example.org", "12345678")),
            Err(Denied::NotEligible)
        );
        assert!(sender.sent().is_empty());
    }

    /// Runs one scripted exchange and returns every answer, so two addresses can be compared.
    fn script(otp: &EmailOtp, clock: &ManualClock, who: &str) -> Vec<Result<(), Denied>> {
        let mut out = vec![];
        out.push(otp.check(&EID, &proof(who, "12345678")).map(|_| ()));
        out.push(otp.send_code(who));
        out.push(otp.send_code(who));
        for _ in 0..3 {
            out.push(otp.check(&EID, &proof(who, "00000000")).map(|_| ()));
        }
        out.push(otp.check(&EID, &proof(who, "00000000")).map(|_| ()));
        clock.advance(Duration::from_secs(60));
        out.push(otp.send_code(who));
        clock.advance(Duration::from_secs(600));
        out.push(otp.check(&EID, &proof(who, "00000000")).map(|_| ()));
        for _ in 0..8 {
            clock.advance(Duration::from_secs(60));
            out.push(otp.send_code(who));
        }
        out
    }

    #[test]
    fn unlisted_and_listed_addresses_get_the_same_answers() {
        let (a, _, ca) = setup();
        let (b, _, cb) = setup();
        let listed = script(&a, &ca, "bob@example.org");
        let unlisted = script(&b, &cb, "eve@example.org");
        assert_eq!(listed, unlisted);
        assert!(listed.contains(&Err(Denied::RateLimited {
            retry_after: Duration::from_secs(60)
        })));
        assert!(listed.contains(&Err(Denied::TooManyAttempts)));
        assert!(listed.contains(&Err(Denied::Expired)));
    }

    #[test]
    fn unlisted_address_gets_no_email_and_never_a_grant() {
        let (otp, sender, _) = setup();
        assert_eq!(otp.send_code("eve@example.org"), Ok(()));
        assert!(sender.sent().is_empty());
        let st = otp.lock();
        let code = st.entries["eve@example.org"]
            .pending
            .as_ref()
            .unwrap()
            .code
            .clone();
        drop(st);
        // even the phantom code (unknown to anyone) does not open an unlisted address
        assert_eq!(
            otp.check(&EID, &proof("eve@example.org", &code)),
            Err(Denied::BadProof)
        );
    }

    fn fill_phantoms(otp: &EmailOtp) {
        for i in 0..MAX_UNLISTED {
            // the last one is refused once the candidates hold slots
            let _ = otp.send_code(&format!("u{i}@example.org"));
        }
    }

    #[test]
    fn unlisted_phantoms_are_bounded_and_only_lapsed_ones_are_evicted() {
        let (otp, _, clock) = setup();
        fill_phantoms(&otp);
        // all live: a new unlisted address is refused like a listed one at its cap
        assert_eq!(
            otp.send_code("eve@example.org"),
            Err(Denied::TooManyAttempts)
        );
        assert_eq!(otp.lock().entries.len(), MAX_UNLISTED);
        // once their window lapsed the oldest make room
        clock.advance(DEFAULT_SEND_WINDOW);
        otp.send_code("eve@example.org").unwrap();
        let st = otp.lock();
        assert_eq!(st.unlisted, MAX_UNLISTED);
        assert_eq!(st.entries.len(), MAX_UNLISTED);
    }

    #[test]
    fn a_phantom_flood_does_not_split_listed_from_unlisted_candidates() {
        // the attacker sends 5 codes to each candidate, floods, then sends a sixth.
        let cfg = OtpConfig {
            cooldown: Duration::from_secs(1),
            ..OtpConfig::default()
        };
        let (otp, _, clock) = setup_with(cfg);
        let cands = ["bob@example.org", "ghost@example.org"];
        for _ in 0..5 {
            for c in cands {
                otp.send_code(c).unwrap();
            }
            clock.advance(Duration::from_secs(2));
        }
        fill_phantoms(&otp);
        let answers: Vec<_> = cands.iter().map(|c| otp.send_code(c)).collect();
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0], Err(Denied::TooManyAttempts));
    }

    #[test]
    fn send_cap_is_a_sliding_window() {
        let (otp, sender, clock) = setup();
        for _ in 0..5 {
            otp.send_code(ALICE).unwrap();
            clock.advance(Duration::from_secs(60));
        }
        assert_eq!(otp.send_code(ALICE), Err(Denied::TooManyAttempts));
        // the lock-out does not persist: the oldest send leaves the window
        clock.advance(Duration::from_secs(3600));
        otp.send_code(ALICE).unwrap();
        assert_eq!(sender.sent().len(), 6);
        assert!(otp.check(&EID, &proof(ALICE, &last_code(&sender))).is_ok());
    }

    #[test]
    fn a_send_inside_the_cooldown_keeps_the_pending_code() {
        let (otp, sender, clock) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        clock.advance(Duration::from_secs(10));
        assert!(matches!(
            otp.send_code(ALICE),
            Err(Denied::RateLimited { .. })
        ));
        assert!(otp.check(&EID, &proof(ALICE, &code)).is_ok());
    }

    #[test]
    fn restore_gives_back_a_consumed_code_once() {
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        let p = proof(ALICE, &code);
        otp.restore(&EID, &p);
        assert!(otp.check(&EID, &p).is_ok());
        // a wrong code or another election does not restore it
        otp.restore(&EID, &proof(ALICE, &wrong(&code)));
        otp.restore(&[0x99; 32], &p);
        assert_eq!(otp.check(&EID, &p), Err(Denied::BadProof));
        otp.restore(&EID, &p);
        assert!(otp.check(&EID, &p).is_ok());
    }

    #[test]
    fn a_store_failure_does_not_burn_the_code() {
        struct Flaky(Mutex<bool>, MemoryStore);
        impl IssuanceStore for Flaky {
            fn bind(
                &self,
                eid: &ElectionId,
                key: &[u8; 32],
                v: &VoterId,
                w: u64,
                cap: Option<u32>,
            ) -> Result<Bound, StoreError> {
                if std::mem::take(&mut *self.0.lock().unwrap()) {
                    return Err(StoreError("down".into()));
                }
                self.1.bind(eid, key, v, w, cap)
            }
        }
        let issuer = Issuer::new(
            CspSigningKey::from_seed(&[5; 32]),
            Flaky(Mutex::new(true), MemoryStore::new()),
        );
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let p = proof(ALICE, &last_code(&sender));
        assert!(matches!(
            issuer.issue(&otp, &EID, &p, &V1, None),
            Err(IssueError::Store(_))
        ));
        assert!(issuer.issue(&otp, &EID, &p, &V1, None).is_ok());
    }

    #[test]
    fn sender_failure_refunds_the_send_and_removes_the_code() {
        let (otp, sender, _) = setup();
        sender.set_fail(true);
        for _ in 0..10 {
            assert_eq!(
                otp.send_code(ALICE),
                Err(Denied::Other("sender failed".to_owned()))
            );
        }
        assert!(sender.sent().is_empty());
        // neither the count nor the cooldown was spent, and no code is pending
        assert_eq!(
            otp.check(&EID, &proof(ALICE, "12345678")),
            Err(Denied::BadProof)
        );
        sender.set_fail(false);
        otp.send_code(ALICE).unwrap();
        assert!(otp.check(&EID, &proof(ALICE, &last_code(&sender))).is_ok());
    }

    /// Calls `check` with the right code from inside `send`, then fails.
    struct ReentrantSender {
        otp: Arc<std::sync::OnceLock<Arc<EmailOtp>>>,
        results: Arc<Mutex<Vec<Result<Grant, Denied>>>>,
        sent: Arc<Mutex<Vec<(String, String)>>>,
        healed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl EmailSender for ReentrantSender {
        fn send(&self, to: &str, code: &str) -> Result<(), String> {
            if self.healed.load(std::sync::atomic::Ordering::SeqCst) {
                self.sent
                    .lock()
                    .unwrap()
                    .push((to.to_owned(), code.to_owned()));
                return Ok(());
            }
            if let Some(otp) = self.otp.get() {
                let r = otp.check(&EID, &proof(to, code));
                self.results.lock().unwrap().push(r);
            }
            Err("sender failed".to_owned())
        }
    }

    #[test]
    fn code_is_not_accepted_before_its_send_succeeded() {
        let cell = Arc::new(std::sync::OnceLock::new());
        let results = Arc::new(Mutex::new(Vec::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let healed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sender = ReentrantSender {
            otp: cell.clone(),
            results: results.clone(),
            sent: sent.clone(),
            healed: healed.clone(),
        };
        let list = Allowlist::from_csv(EID, "alice@example.org,7\n").unwrap();
        let clock = ManualClock::new();
        let otp = Arc::new(EmailOtp::new(
            EID,
            move |e| list.weight_of(e),
            sender,
            OtpConfig::default(),
            clock,
        ));
        assert!(cell.set(otp.clone()).is_ok());
        // the clock never moves: no cooldown may build up from the failed sends
        for _ in 0..100 {
            assert!(matches!(otp.send_code(ALICE), Err(Denied::Other(_))));
        }
        let results = results.lock().unwrap();
        assert_eq!(results.len(), 100);
        assert!(results.iter().all(|r| *r == Err(Denied::BadProof)));
        drop(results);
        healed.store(true, std::sync::atomic::Ordering::SeqCst);
        otp.send_code(ALICE).unwrap();
        let code = sent.lock().unwrap().last().unwrap().1.clone();
        // all tries are still available: spend all but one, then succeed
        for _ in 0..OtpConfig::default().max_tries - 1 {
            assert_eq!(
                otp.check(&EID, &proof(ALICE, &wrong(&code))),
                Err(Denied::BadProof)
            );
        }
        assert!(otp.check(&EID, &proof(ALICE, &code)).is_ok());
    }

    #[test]
    fn sender_failure_keeps_the_previous_cooldown() {
        let (otp, sender, clock) = setup();
        otp.send_code(ALICE).unwrap();
        clock.advance(Duration::from_secs(60));
        sender.set_fail(true);
        assert!(matches!(otp.send_code(ALICE), Err(Denied::Other(_))));
        sender.set_fail(false);
        // restored to the first send, so the cooldown has passed
        otp.send_code(ALICE).unwrap();
    }

    #[test]
    fn malformed_submitted_code_counts_as_a_try() {
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        assert_eq!(otp.check(&EID, &proof(ALICE, "abc")), Err(Denied::BadProof));
        assert_eq!(
            otp.check(&EID, &proof(ALICE, &format!("{code}0"))),
            Err(Denied::BadProof)
        );
        assert_eq!(
            otp.check(&EID, &proof(ALICE, "")),
            Err(Denied::TooManyAttempts)
        );
        assert_eq!(otp.check(&EID, &proof(ALICE, &code)), Err(Denied::BadProof));
    }

    #[test]
    fn foreign_eid_is_not_eligible_and_changes_nothing() {
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        let other = [0x99; 32];
        for _ in 0..5 {
            assert_eq!(
                otp.check(&other, &proof(ALICE, &code)),
                Err(Denied::NotEligible)
            );
        }
        assert_eq!(sender.sent().len(), 1);
        // tries untouched: the code still works after many foreign attempts
        assert!(otp.check(&EID, &proof(ALICE, &code)).is_ok());
    }

    #[test]
    fn config_is_clamped() {
        let (otp, sender, _) = setup_with(OtpConfig {
            code_digits: 0,
            ttl: Duration::ZERO,
            cooldown: Duration::ZERO,
            max_sends: 0,
            send_window: Duration::ZERO,
            max_tries: 0,
        });
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        assert_eq!(code.len(), 6);
        assert_eq!(otp.send_code(ALICE), Err(Denied::TooManyAttempts));
        assert_eq!(
            otp.check(&EID, &proof(ALICE, &wrong(&code))),
            Err(Denied::TooManyAttempts)
        );
        let (otp, sender, _) = setup_with(OtpConfig {
            code_digits: 40,
            ..OtpConfig::default()
        });
        otp.send_code(ALICE).unwrap();
        assert_eq!(last_code(&sender).len(), 9);
    }

    #[test]
    fn same_identifier_via_allowlist_then_email_is_already_issued() {
        let list = Allowlist::from_csv(EID, "alice@example.org\n").unwrap();
        let issuer = Issuer::new(CspSigningKey::from_seed(&[5; 32]), MemoryStore::new());
        issuer
            .issue(&list, &EID, &ALICE.to_owned(), &V1, None)
            .unwrap();
        let (otp, sender, _) = setup();
        otp.send_code(ALICE).unwrap();
        let code = last_code(&sender);
        assert_eq!(
            issuer.issue(&otp, &EID, &proof(ALICE, &code), &V2, None),
            Err(IssueError::AlreadyIssued)
        );
        // the code was consumed even though the bind refused
        assert_eq!(otp.check(&EID, &proof(ALICE, &code)), Err(Denied::BadProof));
    }

    /// Replays fixed `u64` values, then repeats the last one forever.
    struct Source(Vec<u64>, usize);

    impl TryRng for Source {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(self.try_next_u64()? as u32)
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let i = self.1.min(self.0.len() - 1);
            self.1 += 1;
            Ok(self.0[i])
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            for b in dst {
                *b = self.try_next_u64()? as u8;
            }
            Ok(())
        }
    }

    impl TryCryptoRng for Source {}

    #[test]
    fn draw_code_rejects_at_and_above_the_threshold() {
        for digits in 6..=9u32 {
            let m = 10u64.pow(digits);
            let limit = u64::MAX - (u64::MAX % m);
            let mut src = Source(vec![u64::MAX, limit, limit - 1], 0);
            let code = draw_code(&mut src, digits);
            // the first two draws are rejected, the third (limit - 1) is used
            assert_eq!(src.1, 3);
            assert_eq!(
                *code,
                format!("{:0w$}", (limit - 1) % m, w = digits as usize)
            );
            assert_eq!(code.len(), digits as usize);
        }
    }

    #[test]
    fn draw_code_zero_pads_and_outputs_only_digits() {
        let mut src = Source(vec![42], 0);
        assert_eq!(*draw_code(&mut src, 8), "00000042");
        let mut rng = wardens_crypto::os_rng();
        for digits in 6..=9u32 {
            for _ in 0..50 {
                let c = draw_code(&mut rng, digits);
                assert_eq!(c.len(), digits as usize);
                assert!(c.bytes().all(|b| b.is_ascii_digit()));
            }
        }
    }
}
