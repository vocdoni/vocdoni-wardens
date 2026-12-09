//! Password condition backed by Argon2id.
use std::collections::HashMap;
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

/// Wrong guesses allowed per user per window.
const MAX_ATTEMPTS: u32 = 5;
/// Length of the lockout window, counted from a user's first attempt.
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Longest accepted password, in bytes.
const MAX_PASSWORD_LEN: usize = 1024;
/// Cap on the lockout map.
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

#[derive(Clone, Copy, Debug)]
struct Attempts {
    count: u32,
    /// Clock reading of the first attempt in the current window.
    started: Duration,
}

/// Users with Argon2id password hashes and weights, for one election.
///
/// Each verify allocates the entry's Argon2 memory (19 MiB at the defaults); consumers bound
/// concurrent calls and should add per-IP limits.
///
/// The lockout map holds 10,000 users; when it is full
/// the oldest entry is dropped, even a locked one.
/// Without a per-IP limit in front, an attacker can evict a lock with 10,000 requests.
pub struct Passwords {
    eid: ElectionId,
    users: HashMap<String, (PasswordHash, u64)>,
    dummy: PasswordHash,
    clock: Box<dyn Clock>,
    state: Mutex<HashMap<String, Attempts>>,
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
            state: Mutex::new(HashMap::new()),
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

    /// Counts one attempt for `user`, or says how long the user is locked out.
    fn count_attempt(&self, user: &str) -> Result<(), Denied> {
        let now = self.clock.now();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(a) = state.get_mut(user) {
            let elapsed = now.saturating_sub(a.started);
            if elapsed >= WINDOW {
                *a = Attempts {
                    count: 1,
                    started: now,
                };
                return Ok(());
            }
            if a.count >= MAX_ATTEMPTS {
                return Err(Denied::RateLimited {
                    retry_after: WINDOW.saturating_sub(elapsed),
                });
            }
            a.count += 1;
            return Ok(());
        }
        if state.len() >= self.max_entries {
            state.retain(|_, a| now.saturating_sub(a.started) < WINDOW);
            while state.len() >= self.max_entries.max(1) {
                let oldest = state
                    .iter()
                    .min_by_key(|(_, a)| a.started)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => state.remove(&k),
                    None => break,
                };
            }
        }
        state.insert(
            user.to_owned(),
            Attempts {
                count: 1,
                started: now,
            },
        );
        Ok(())
    }

    fn clear(&self, user: &str) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.remove(user);
    }
}

impl Condition for Passwords {
    type Proof = (String, Zeroizing<String>);

    fn check(&self, eid: &ElectionId, proof: &Self::Proof) -> Result<Grant, Denied> {
        if eid != &self.eid {
            return Err(Denied::NotEligible);
        }
        let (user, password) = proof;
        let Some(user) = normalize_identifier(user, false) else {
            return Err(Denied::BadProof);
        };
        if password.len() > MAX_PASSWORD_LEN {
            return Err(Denied::BadProof);
        }
        self.count_attempt(&user)?;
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
                self.clear(&user);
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

    fn proof(user: &str, pw: &str) -> (String, Zeroizing<String>) {
        (user.to_owned(), Zeroizing::new(pw.to_owned()))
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

    #[test]
    fn lockout_after_five_and_unlock_after_window() {
        let (p, clock) = setup();
        for _ in 0..5 {
            assert_eq!(p.check(&EID, &proof("alice", "x")), Err(Denied::BadProof));
        }
        let before = p.verifies();
        // Even the right password is refused while locked, with no Argon2 work.
        let r = p.check(&EID, &proof("alice", "correct horse"));
        assert!(matches!(r, Err(Denied::RateLimited { .. })));
        assert_eq!(p.verifies(), before);
        clock.advance(WINDOW);
        assert!(p.check(&EID, &proof("alice", "correct horse")).is_ok());
    }

    #[test]
    fn retry_after_reports_remaining_window() {
        let (p, clock) = setup();
        for _ in 0..5 {
            let _ = p.check(&EID, &proof("alice", "x"));
        }
        clock.advance(Duration::from_secs(60));
        assert_eq!(
            p.check(&EID, &proof("alice", "x")),
            Err(Denied::RateLimited {
                retry_after: WINDOW - Duration::from_secs(60)
            })
        );
    }

    #[test]
    fn unknown_user_locked_out_like_known_one() {
        let (p, clock) = setup();
        for _ in 0..5 {
            assert_eq!(p.check(&EID, &proof("ghost", "x")), Err(Denied::BadProof));
        }
        assert!(matches!(
            p.check(&EID, &proof("ghost", "x")),
            Err(Denied::RateLimited { .. })
        ));
        clock.advance(WINDOW);
        assert_eq!(p.check(&EID, &proof("ghost", "x")), Err(Denied::BadProof));
    }

    #[test]
    fn success_clears_the_counter() {
        let (p, _) = setup();
        for _ in 0..4 {
            let _ = p.check(&EID, &proof("alice", "x"));
        }
        assert!(p.check(&EID, &proof("alice", "correct horse")).is_ok());
        for _ in 0..5 {
            assert_eq!(p.check(&EID, &proof("alice", "x")), Err(Denied::BadProof));
        }
    }

    #[test]
    fn sixteen_threads_run_at_most_five_verifies() {
        let (p, _) = setup();
        let results: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..16)
                .map(|_| s.spawn(|| p.check(&EID, &proof("alice", "guess"))))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(p.verifies(), 5);
        let limited = results
            .iter()
            .filter(|r| matches!(r, Err(Denied::RateLimited { .. })))
            .count();
        assert_eq!(limited, 11);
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
        assert!(p.state.lock().unwrap().is_empty());
    }

    #[test]
    fn foreign_eid_is_not_eligible_without_argon2_or_state() {
        let (p, _) = setup();
        assert_eq!(
            p.check(&[2; 32], &proof("alice", "correct horse")),
            Err(Denied::NotEligible)
        );
        assert_eq!(p.verifies(), 0);
        assert!(p.state.lock().unwrap().is_empty());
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
        let (p, clock) = setup();
        (p.with_max_entries(3), clock)
    }

    fn count_of(p: &Passwords, user: &str) -> Option<u32> {
        p.state.lock().unwrap().get(user).map(|a| a.count)
    }

    #[test]
    fn eviction_drops_the_oldest_when_all_unexpired() {
        let (p, clock) = three_users_with_cap();
        for u in ["u1", "u2", "u3"] {
            let _ = p.check(&EID, &proof(u, "x"));
            clock.advance(Duration::from_secs(1));
        }
        let _ = p.check(&EID, &proof("u4", "x"));
        let state = p.state.lock().unwrap();
        assert_eq!(state.len(), 3);
        assert!(!state.contains_key("u1"));
        assert!(state.contains_key("u2") && state.contains_key("u3") && state.contains_key("u4"));
    }

    #[test]
    fn eviction_drops_an_expired_entry_before_older_live_ones() {
        let (p, clock) = three_users_with_cap();
        // u1 is oldest but gets a second attempt later; u2 started earlier than u3.
        let _ = p.check(&EID, &proof("u1", "x"));
        clock.advance(Duration::from_secs(10 * 60));
        let _ = p.check(&EID, &proof("u2", "x"));
        let _ = p.check(&EID, &proof("u2", "x"));
        let _ = p.check(&EID, &proof("u3", "x"));
        // u1's window has expired (16 min), u2 and u3 are live.
        clock.advance(Duration::from_secs(6 * 60));
        let _ = p.check(&EID, &proof("u4", "x"));
        assert_eq!(count_of(&p, "u1"), None);
        assert_eq!(count_of(&p, "u2"), Some(2));
        assert_eq!(count_of(&p, "u3"), Some(1));
        assert_eq!(count_of(&p, "u4"), Some(1));
        assert_eq!(p.state.lock().unwrap().len(), 3);
    }

    #[test]
    fn locked_user_who_is_not_oldest_stays_locked_after_eviction() {
        let (p, clock) = three_users_with_cap();
        let _ = p.check(&EID, &proof("u1", "x"));
        clock.advance(Duration::from_secs(1));
        for _ in 0..5 {
            let _ = p.check(&EID, &proof("u2", "x"));
        }
        clock.advance(Duration::from_secs(1));
        let _ = p.check(&EID, &proof("u3", "x"));
        let _ = p.check(&EID, &proof("u4", "x"));
        assert_eq!(count_of(&p, "u1"), None);
        assert!(matches!(
            p.check(&EID, &proof("u2", "x")),
            Err(Denied::RateLimited { .. })
        ));
    }
}
