//! Password condition backed by Argon2id.
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::Duration;

use argon2::{
    ARGON2ID_IDENT, Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier,
    Version,
};
use wardens_protocol::ElectionId;
use wardens_protocol::params::MAX_CENSUS_WEIGHT;
use zeroize::Zeroizing;

use crate::allowlist::normalize_identifier;
use crate::condition::{Clock, Condition, Denied, Grant, Identity};

/// Wait after the first failed attempt; each further failure doubles it.
const BACKOFF_BASE: Duration = Duration::from_secs(1);
/// Longest wait, and how long after it a quiet identity is forgiven.
const BACKOFF_CAP: Duration = Duration::from_secs(15 * 60);
/// Buckets that hold the backoff of identities that are not users.
const UNKNOWN_BUCKETS: usize = 4096;
/// Longest accepted password, in bytes.
const MAX_PASSWORD_LEN: usize = 1024;
/// Cap on the backoff map of known users.
const MAX_ENTRIES: usize = 10_000;

/// Why a [`Passwords`] could not be built or a password could not be hashed.
/// Never carries a password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordsError {
    #[error("entry {index}: {reason}")]
    Entry { index: usize, reason: String },
    #[error("hashing failed")]
    Hash,
}

#[derive(Clone, Copy, Debug, Default)]
struct Backoff {
    /// Attempts since the identity was last forgiven or succeeded.
    failures: u32,
    /// The identity may try again at this clock reading.
    next_allowed: Duration,
    /// Clock reading of the latest attempt.
    last: Duration,
}

impl Backoff {
    /// Charges one attempt, or says how long to wait. The attempt is charged before its hash runs,
    /// so concurrent guesses at one identity are refused rather than all verified.
    fn charge(&mut self, now: Duration) -> Result<(), Denied> {
        if self.failures > 0 && now >= self.next_allowed.saturating_add(BACKOFF_CAP) {
            self.failures = 0;
        }
        if now < self.next_allowed {
            return Err(Denied::RateLimited {
                retry_after: self.next_allowed.saturating_sub(now),
            });
        }
        self.failures = self.failures.saturating_add(1);
        let doubled = BACKOFF_BASE.saturating_mul(1u32 << (self.failures - 1).min(20));
        self.next_allowed = now.saturating_add(doubled.min(BACKOFF_CAP));
        self.last = now;
        Ok(())
    }
}

struct Throttle {
    /// Known users, by `(user, source)`; bounded by `max_entries`.
    known: HashMap<(String, String), Backoff>,
    /// Identities that are not users share these buckets, so a flood of made-up names cannot
    /// evict a real user's backoff.
    unknown: Vec<Backoff>,
    hasher: RandomState,
}

/// What a user submits to [`Passwords`]: the credentials and the origin of the request.
pub struct PasswordProof {
    pub user: String,
    pub password: Zeroizing<String>,
    /// Origin of the request (for example an IP class); the backoff is kept per
    /// `(user, source)`. Must not be empty.
    pub source: String,
}

impl PasswordProof {
    pub fn new(
        user: impl Into<String>,
        password: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        PasswordProof {
            user: user.into(),
            password: Zeroizing::new(password.into()),
            source: source.into(),
        }
    }
}

/// Users with Argon2id password hashes and weights, for one election.
///
/// Each verify allocates the entry's Argon2 memory (19 MiB at the defaults); consumers bound
/// concurrent calls and should add per-IP limits.
///
/// A failed attempt makes the same `(identity, source)` wait 1 s, then 2 s, 4 s and so on up to
/// 15 min; a success resets it. The source is the caller's request origin (an IP class) and is
/// mandatory, so an attacker only delays the identity for its own source; one that shares the
/// user's source can still hold the user out (SPEC section 12.5). The map of known users holds
/// 10,000 entries and drops the oldest when full.
pub struct Passwords {
    eid: ElectionId,
    users: HashMap<String, (PasswordHash, u64)>,
    dummy: PasswordHash,
    clock: Box<dyn Clock>,
    state: Mutex<Throttle>,
    max_entries: usize,
    #[cfg(test)]
    verifies: std::sync::atomic::AtomicUsize,
}

fn parse_phc(phc: &str) -> Result<PasswordHash, String> {
    let ph = PasswordHash::new(phc).map_err(|_| "not a valid PHC string".to_owned())?;
    if ph.algorithm != ARGON2ID_IDENT || ph.version != Some(19) {
        return Err("not argon2id v19".to_owned());
    }
    Ok(ph)
}

impl Passwords {
    /// Builds the condition for `eid` from `(user, PHC string, weight)` entries.
    pub fn new(
        eid: ElectionId,
        entries: Vec<(String, String, u64)>,
        clock: impl Clock + 'static,
    ) -> Result<Passwords, PasswordsError> {
        let mut users = HashMap::new();
        let mut first_params = None;
        for (index, (user, phc, weight)) in entries.into_iter().enumerate() {
            let fail = |reason: &str| PasswordsError::Entry {
                index,
                reason: reason.to_owned(),
            };
            let key = normalize_identifier(&user, false).ok_or_else(|| fail("invalid user"))?;
            if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
                return Err(fail("weight out of range"));
            }
            let ph = parse_phc(&phc).map_err(|r| fail(&r))?;
            let params = Params::try_from(&ph).map_err(|_| fail("bad parameters"))?;
            if ph.salt.is_none() || ph.hash.is_none() {
                return Err(fail("missing salt or hash"));
            }
            first_params.get_or_insert(params);
            if users.insert(key, (ph, weight)).is_some() {
                return Err(fail("duplicate user"));
            }
        }
        let argon = match first_params {
            Some(p) => Argon2::new(Algorithm::Argon2id, Version::V0x13, p),
            None => Argon2::default(),
        };
        let mut rng = wardens_crypto::os_rng();
        let dummy: PasswordHash = argon
            .hash_password_with_rng(&mut rng, b"dummy password for unknown users")
            .map_err(|_| PasswordsError::Hash)?;
        Ok(Passwords {
            eid,
            users,
            dummy,
            clock: Box::new(clock),
            state: Mutex::new(Throttle {
                known: HashMap::new(),
                unknown: vec![Backoff::default(); UNKNOWN_BUCKETS],
                hasher: RandomState::new(),
            }),
            max_entries: MAX_ENTRIES,
            #[cfg(test)]
            verifies: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Hashes `password` with Argon2id (crate defaults: m = 19456 KiB, t = 2, p = 1) and a random
    /// salt; returns the PHC string.
    pub fn hash<R: rand_core::CryptoRng + ?Sized>(
        password: &str,
        rng: &mut R,
    ) -> Result<String, PasswordsError> {
        let ph: PasswordHash = Argon2::default()
            .hash_password_with_rng(rng, password.as_bytes())
            .map_err(|_| PasswordsError::Hash)?;
        Ok(ph.to_string())
    }

    #[cfg(test)]
    fn with_max_entries(mut self, n: usize) -> Self {
        self.max_entries = n;
        self
    }

    #[cfg(test)]
    fn verifies(&self) -> usize {
        self.verifies.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Charges one attempt of `user` from `source`, or says how long to wait.
    fn charge(&self, user: &str, source: &str) -> Result<(), Denied> {
        let now = self.clock.now();
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !self.users.contains_key(user) {
            let i = st.hasher.hash_one((user, source)) as usize % UNKNOWN_BUCKETS;
            return st.unknown.get_mut(i).map_or(Ok(()), |b| b.charge(now));
        }
        let key = (user.to_owned(), source.to_owned());
        if !st.known.contains_key(&key) && st.known.len() >= self.max_entries {
            st.known
                .retain(|_, b| now < b.next_allowed.saturating_add(BACKOFF_CAP));
            while st.known.len() >= self.max_entries.max(1) {
                let oldest = st
                    .known
                    .iter()
                    .min_by_key(|(_, b)| b.last)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => st.known.remove(&k),
                    None => break,
                };
            }
        }
        st.known.entry(key).or_default().charge(now)
    }

    fn clear(&self, user: &str, source: &str) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.known.remove(&(user.to_owned(), source.to_owned()));
    }
}

impl Condition for Passwords {
    type Proof = PasswordProof;

    fn check(&self, eid: &ElectionId, proof: &PasswordProof) -> Result<Grant, Denied> {
        if eid != &self.eid {
            return Err(Denied::NotEligible);
        }
        let PasswordProof {
            user,
            password,
            source,
        } = proof;
        // An empty source would share one backoff between every caller, so a guesser could
        // hold a user out.
        if source.is_empty() {
            return Err(Denied::Other("source required".to_owned()));
        }
        let Some(user) = normalize_identifier(user, false) else {
            return Err(Denied::BadProof);
        };
        if password.len() > MAX_PASSWORD_LEN {
            return Err(Denied::BadProof);
        }
        self.charge(&user, source)?;
        // The Argon2 work runs outside the lock; unknown users verify against the dummy hash.
        let entry = self.users.get(&user);
        let hash = entry.map_or(&self.dummy, |(ph, _)| ph);
        #[cfg(test)]
        self.verifies
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ok = Argon2::default()
            .verify_password(password.as_bytes(), hash)
            .is_ok();
        match entry {
            Some((_, weight)) if ok => {
                self.clear(&user, source);
                Ok(Grant {
                    identity: Identity::new(user.into_bytes()),
                    weight: *weight,
                })
            }
            _ => Err(Denied::BadProof),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::ManualClock;
    use rand::SeedableRng;
    use rand::rngs::ChaCha20Rng;

    const EID: ElectionId = [1; 32];

    fn cheap_hash(password: &str, salt_seed: u64) -> String {
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(64, 1, 1, None).unwrap(),
        );
        let mut rng = ChaCha20Rng::seed_from_u64(salt_seed);
        let ph: PasswordHash = argon
            .hash_password_with_rng(&mut rng, password.as_bytes())
            .unwrap();
        ph.to_string()
    }

    fn setup() -> (Passwords, ManualClock) {
        let clock = ManualClock::new();
        let p = Passwords::new(
            EID,
            vec![
                ("alice".into(), cheap_hash("correct horse", 1), 3),
                ("Bob".into(), cheap_hash("hunter2", 2), 1),
            ],
            clock.clone(),
        )
        .unwrap();
        (p, clock)
    }

    const SRC: &str = "192.0.2.0/24";

    fn proof(user: &str, pw: &str) -> PasswordProof {
        PasswordProof::new(user, pw, SRC)
    }

    #[test]
    fn success_and_case_sensitive_identity() {
        let (p, _) = setup();
        let g = p.check(&EID, &proof("Bob", "hunter2")).unwrap();
        assert_eq!(g.identity.as_bytes(), b"Bob");
        assert_eq!(g.weight, 1);
        assert_eq!(
            p.check(&EID, &proof("bob", "hunter2")),
            Err(Denied::BadProof)
        );
    }

    #[test]
    fn wrong_password_and_unknown_user() {
        let (p, _) = setup();
        assert_eq!(
            p.check(&EID, &proof("alice", "nope")),
            Err(Denied::BadProof)
        );
        assert_eq!(
            p.check(&EID, &proof("mallory", "correct horse")),
            Err(Denied::BadProof)
        );
    }

    const SEC: Duration = Duration::from_secs(1);

    fn bad(p: &Passwords, user: &str) -> Result<Grant, Denied> {
        p.check(&EID, &proof(user, "x"))
    }

    #[test]
    fn each_failure_doubles_the_wait_up_to_the_cap() {
        let (p, clock) = setup();
        let mut wait = SEC;
        for _ in 0..12 {
            assert_eq!(bad(&p, "alice"), Err(Denied::BadProof));
            let want = wait.min(BACKOFF_CAP);
            assert_eq!(
                bad(&p, "alice"),
                Err(Denied::RateLimited { retry_after: want })
            );
            clock.advance(want);
            wait *= 2;
        }
        // at the cap the wait stays 15 min
        assert_eq!(bad(&p, "alice"), Err(Denied::BadProof));
        assert_eq!(
            bad(&p, "alice"),
            Err(Denied::RateLimited {
                retry_after: BACKOFF_CAP
            })
        );
    }

    #[test]
    fn a_refused_attempt_does_no_argon2_work_and_costs_nothing_more() {
        let (p, clock) = setup();
        assert_eq!(bad(&p, "alice"), Err(Denied::BadProof));
        let before = p.verifies();
        for _ in 0..50 {
            assert!(matches!(
                p.check(&EID, &proof("alice", "correct horse")),
                Err(Denied::RateLimited { .. })
            ));
        }
        assert_eq!(p.verifies(), before);
        // refused attempts do not extend the wait
        clock.advance(SEC);
        assert!(p.check(&EID, &proof("alice", "correct horse")).is_ok());
    }

    #[test]
    fn an_attackers_failures_hold_the_right_password_out_for_at_most_the_cap() {
        let (p, clock) = setup();
        // the attacker fails every time the backoff allows, for a day
        let mut waited = Duration::ZERO;
        while waited < Duration::from_secs(24 * 3600) {
            let _ = bad(&p, "alice");
            let Err(Denied::RateLimited { retry_after }) = bad(&p, "alice") else {
                panic!("not throttled")
            };
            assert!(retry_after <= BACKOFF_CAP);
            clock.advance(retry_after);
            waited += retry_after;
        }
        // the victim, one wait after the attacker's latest failure, gets in
        let _ = bad(&p, "alice");
        clock.advance(BACKOFF_CAP);
        assert!(p.check(&EID, &proof("alice", "correct horse")).is_ok());
    }

    #[test]
    fn a_quiet_identity_is_forgiven_and_success_resets() {
        let (p, clock) = setup();
        for _ in 0..6 {
            let _ = bad(&p, "alice");
            clock.advance(BACKOFF_CAP);
        }
        clock.advance(BACKOFF_CAP);
        // forgiven: the next failure waits the base again
        assert_eq!(bad(&p, "alice"), Err(Denied::BadProof));
        assert_eq!(
            bad(&p, "alice"),
            Err(Denied::RateLimited { retry_after: SEC })
        );
        clock.advance(SEC);
        assert!(p.check(&EID, &proof("alice", "correct horse")).is_ok());
        // a success cleared it: no wait before the next attempt
        assert_eq!(bad(&p, "alice"), Err(Denied::BadProof));
        assert_eq!(count_of(&p, "alice", SRC), Some(1));
    }

    #[test]
    fn an_attacker_cannot_delay_a_user_from_another_source() {
        let (p, clock) = setup();
        let from = |src: &str, pw: &str| p.check(&EID, &PasswordProof::new("alice", pw, src));
        // the attacker fails every time its backoff allows, for a day
        let mut waited = Duration::ZERO;
        while waited < Duration::from_secs(24 * 3600) {
            let _ = from("198.51.100.0/24", "x");
            let Err(Denied::RateLimited { retry_after }) = from("198.51.100.0/24", "x") else {
                panic!("not throttled")
            };
            clock.advance(retry_after);
            waited += retry_after;
        }
        // at any moment the user, from its own source, is verified at once
        let _ = from("198.51.100.0/24", "x");
        assert!(from("203.0.113.0/24", "correct horse").is_ok());
    }

    #[test]
    fn a_source_is_required() {
        let (p, _) = setup();
        let r = p.check(&EID, &PasswordProof::new("alice", "correct horse", ""));
        assert!(matches!(r, Err(Denied::Other(_))));
        assert_eq!(p.verifies(), 0);
        assert!(p.state.lock().unwrap().known.is_empty());
    }

    #[test]
    fn an_attacker_sharing_the_users_source_still_delays_the_user() {
        // the residual SPEC section 12.5 states: one source key, one backoff
        let (p, _) = setup();
        let _ = bad(&p, "alice");
        assert!(matches!(
            p.check(&EID, &proof("alice", "correct horse")),
            Err(Denied::RateLimited { .. })
        ));
    }

    #[test]
    fn unknown_identities_are_throttled_like_known_ones_in_fixed_memory() {
        let (p, clock) = setup();
        assert_eq!(bad(&p, "ghost"), Err(Denied::BadProof));
        assert_eq!(
            bad(&p, "ghost"),
            Err(Denied::RateLimited { retry_after: SEC })
        );
        clock.advance(SEC);
        assert_eq!(bad(&p, "ghost"), Err(Denied::BadProof));
        for i in 0..3 * UNKNOWN_BUCKETS {
            let _ = bad(&p, &format!("made-up-{i}"));
        }
        assert!(p.state.lock().unwrap().known.is_empty());
    }

    #[test]
    fn a_flood_of_unknown_names_does_not_evict_a_users_backoff() {
        let (p, _) = setup();
        let _ = bad(&p, "alice");
        for i in 0..3 * UNKNOWN_BUCKETS {
            let _ = bad(&p, &format!("made-up-{i}"));
        }
        assert!(matches!(
            p.check(&EID, &proof("alice", "correct horse")),
            Err(Denied::RateLimited { .. })
        ));
    }

    #[test]
    fn sixteen_threads_run_one_verify() {
        let (p, _) = setup();
        let results: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..16)
                .map(|_| s.spawn(|| p.check(&EID, &proof("alice", "guess"))))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(p.verifies(), 1);
        let limited = results
            .iter()
            .filter(|r| matches!(r, Err(Denied::RateLimited { .. })))
            .count();
        assert_eq!(limited, 15);
    }

    #[test]
    fn long_password_and_bad_user_are_bad_proof_without_argon2() {
        let (p, _) = setup();
        assert_eq!(
            p.check(&EID, &proof("alice", &"a".repeat(1025))),
            Err(Denied::BadProof)
        );
        assert_eq!(p.check(&EID, &proof("al ice", "x")), Err(Denied::BadProof));
        assert_eq!(p.check(&EID, &proof("", "x")), Err(Denied::BadProof));
        assert_eq!(p.verifies(), 0);
        assert!(p.state.lock().unwrap().known.is_empty());
    }

    #[test]
    fn foreign_eid_is_not_eligible_without_argon2_or_state() {
        let (p, _) = setup();
        assert_eq!(
            p.check(&[2; 32], &proof("alice", "correct horse")),
            Err(Denied::NotEligible)
        );
        assert_eq!(p.verifies(), 0);
        assert!(p.state.lock().unwrap().known.is_empty());
    }

    #[test]
    fn new_rejects_bad_entries() {
        let good = cheap_hash("x", 3);
        let mk = |entries| Passwords::new(EID, entries, ManualClock::new()).err();
        // a genuine argon2i hash must be refused for its algorithm
        let ph: PasswordHash = Argon2::new(
            Algorithm::Argon2i,
            Version::V0x13,
            Params::new(64, 1, 1, None).unwrap(),
        )
        .hash_password_with_rng(&mut ChaCha20Rng::seed_from_u64(4), b"x")
        .unwrap();
        let argon2i = ph.to_string();
        assert!(argon2i.starts_with("$argon2i$"));
        assert!(matches!(
            mk(vec![
                ("u".into(), good.clone(), 1),
                ("v".into(), argon2i, 1)
            ]),
            Some(PasswordsError::Entry { index: 1, .. })
        ));
        let bad_params = good.replacen("m=64", "m=1", 1);
        assert_ne!(bad_params, good);
        let no_hash = good.rsplit_once('$').unwrap().0.to_owned();
        for bad in [bad_params, no_hash] {
            assert!(matches!(
                mk(vec![("u".into(), good.clone(), 1), ("v".into(), bad, 1)]),
                Some(PasswordsError::Entry { index: 1, .. })
            ));
        }
        assert!(matches!(
            mk(vec![("u".into(), "garbage".into(), 1)]),
            Some(PasswordsError::Entry { index: 0, .. })
        ));
        assert!(matches!(
            mk(vec![
                ("u".into(), good.clone(), 1),
                ("u".into(), good.clone(), 1)
            ]),
            Some(PasswordsError::Entry { index: 1, .. })
        ));
        assert!(matches!(
            mk(vec![("a b".into(), good.clone(), 1)]),
            Some(PasswordsError::Entry { index: 0, .. })
        ));
        assert!(mk(vec![("u".into(), good.clone(), 0)]).is_some());
        assert!(mk(vec![("u".into(), good.clone(), MAX_CENSUS_WEIGHT + 1)]).is_some());
        assert!(mk(vec![("u".into(), good, MAX_CENSUS_WEIGHT)]).is_none());
        assert!(mk(vec![]).is_none());
    }

    #[test]
    fn hash_with_defaults_round_trips() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let phc = Passwords::hash("s3cret", &mut rng).unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        let p = Passwords::new(EID, vec![("u".into(), phc, 2)], ManualClock::new()).unwrap();
        assert_eq!(p.check(&EID, &proof("u", "s3cret")).unwrap().weight, 2);
        assert_eq!(p.check(&EID, &proof("u", "other")), Err(Denied::BadProof));
    }

    fn three_users_with_cap() -> (Passwords, ManualClock) {
        let clock = ManualClock::new();
        let users = ["u1", "u2", "u3", "u4"]
            .iter()
            .enumerate()
            .map(|(i, u)| ((*u).to_owned(), cheap_hash("pw", i as u64), 1))
            .collect();
        let p = Passwords::new(EID, users, clock.clone()).unwrap();
        (p.with_max_entries(3), clock)
    }

    fn count_of(p: &Passwords, user: &str, source: &str) -> Option<u32> {
        p.state
            .lock()
            .unwrap()
            .known
            .get(&(user.to_owned(), source.to_owned()))
            .map(|b| b.failures)
    }

    #[test]
    fn eviction_drops_the_oldest_when_all_unexpired() {
        let (p, clock) = three_users_with_cap();
        for u in ["u1", "u2", "u3"] {
            let _ = bad(&p, u);
            clock.advance(SEC);
        }
        let _ = bad(&p, "u4");
        let st = p.state.lock().unwrap();
        assert_eq!(st.known.len(), 3);
        assert!(!st.known.contains_key(&("u1".to_owned(), SRC.to_owned())));
        assert!(st.known.contains_key(&("u4".to_owned(), SRC.to_owned())));
    }

    #[test]
    fn eviction_drops_a_forgiven_entry_first() {
        let (p, clock) = three_users_with_cap();
        let _ = bad(&p, "u1");
        clock.advance(BACKOFF_CAP * 2);
        let _ = bad(&p, "u2");
        clock.advance(SEC);
        let _ = bad(&p, "u3");
        clock.advance(SEC);
        let _ = bad(&p, "u4");
        assert_eq!(count_of(&p, "u1", SRC), None);
        assert_eq!(count_of(&p, "u2", SRC), Some(1));
        assert_eq!(count_of(&p, "u3", SRC), Some(1));
        assert_eq!(count_of(&p, "u4", SRC), Some(1));
    }
}
