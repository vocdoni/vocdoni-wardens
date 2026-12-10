//! Credential issuance with an atomic one-per-identity store and an optional per-election cap.
use std::collections::HashMap;
use std::sync::Mutex;

use wardens_crypto::{h, os_rng};
use wardens_protocol::credential::{Credential, CspPublicKey};
use wardens_protocol::params::MAX_CENSUS_WEIGHT;
use wardens_protocol::tags::hash as ht;
use wardens_protocol::{ElectionId, VoterId};

use crate::condition::{Condition, Denied};
use crate::credential::CspSigningKey;

/// Smallest and largest accepted identity, in bytes.
const IDENTITY_LEN: std::ops::RangeInclusive<usize> = 1..=320;

/// A store failure. Never carries a proof, code or password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("store error: {0}")]
pub struct StoreError(pub String);

/// Why issuance failed. No variant carries a proof, code or password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    #[error("denied: {0}")]
    Denied(#[from] Denied),
    #[error("identity must be 1..=320 bytes")]
    InvalidIdentity,
    #[error("weight {0} out of range")]
    InvalidWeight(u64),
    #[error("a credential was already issued to this identity for another voter")]
    AlreadyIssued,
    #[error("the election already has as many bound identities as its cap")]
    CapReached,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("signing failed")]
    Signing,
}

/// What [`IssuanceStore::bind`] left in the store for an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// The identity's `(voter_id, weight)`: the new pair, or the one already there.
    Stored(VoterId, u64),
    /// The identity is not bound and the election already has `cap` bindings.
    CapReached,
}

/// Remembers which voter_id and weight each identity was bound to, per election.
pub trait IssuanceStore: Send + Sync {
    /// Atomically: a bound identity returns its stored pair, even at the cap; else with
    /// `cap = Some(n)` and `n` bound for `eid`, `CapReached`; else binds and returns the pair.
    /// Must be linearizable across callers: over SQL, the insert and the count in one transaction.
    fn bind(
        &self,
        eid: &ElectionId,
        identity_key: &[u8; 32],
        voter_id: &VoterId,
        weight: u64,
        cap: Option<u32>,
    ) -> Result<Bound, StoreError>;
}

type Bindings = HashMap<(ElectionId, [u8; 32]), (VoterId, u64)>;

/// Mutex over a HashMap. Not durable: a restart forgets every binding and allows a second
/// credential per identity. Tests and demos only.
#[derive(Debug, Default)]
pub struct MemoryStore {
    bindings: Mutex<(Bindings, HashMap<ElectionId, u32>)>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl IssuanceStore for MemoryStore {
    fn bind(
        &self,
        eid: &ElectionId,
        identity_key: &[u8; 32],
        voter_id: &VoterId,
        weight: u64,
        cap: Option<u32>,
    ) -> Result<Bound, StoreError> {
        let mut guard = self.bindings.lock().unwrap_or_else(|p| p.into_inner());
        let (map, counts) = &mut *guard;
        if let Some((v, w)) = map.get(&(*eid, *identity_key)) {
            return Ok(Bound::Stored(*v, *w));
        }
        let count = counts.entry(*eid).or_insert(0);
        if cap.is_some_and(|c| *count >= c) {
            return Ok(Bound::CapReached);
        }
        *count += 1;
        map.insert((*eid, *identity_key), (*voter_id, weight));
        Ok(Bound::Stored(*voter_id, weight))
    }
}

/// Signs credentials for identities that pass a [`Condition`], once per identity and election.
pub struct Issuer<S: IssuanceStore> {
    key: CspSigningKey,
    store: S,
}

impl<S: IssuanceStore> Issuer<S> {
    pub fn new(key: CspSigningKey, store: S) -> Self {
        Self { key, store }
    }

    pub fn public_key(&self) -> CspPublicKey {
        self.key.public_key()
    }

    /// Checks the condition, binds the identity to `voter_id` and signs. A retry for the same
    /// voter_id signs again with the stored weight (other signature bytes, as valid); another
    /// voter_id is refused. `cap` (the election's `max_voters`) bounds the bound identities.
    pub fn issue<C: Condition>(
        &self,
        cond: &C,
        eid: &ElectionId,
        proof: &C::Proof,
        voter_id: &VoterId,
        cap: Option<u32>,
    ) -> Result<Credential, IssueError> {
        let grant = cond.check(eid, proof)?;
        let identity = grant.identity.as_bytes();
        if !IDENTITY_LEN.contains(&identity.len()) {
            return Err(IssueError::InvalidIdentity);
        }
        if !(1..=MAX_CENSUS_WEIGHT).contains(&grant.weight) {
            return Err(IssueError::InvalidWeight(grant.weight));
        }
        let identity_key = h(ht::CSP_IDENTITY, &[identity]);
        let (stored_voter, stored_weight) =
            match self
                .store
                .bind(eid, &identity_key, voter_id, grant.weight, cap)
            {
                Ok(Bound::Stored(v, w)) => (v, w),
                Ok(Bound::CapReached) => return Err(IssueError::CapReached),
                Err(e) => {
                    // A transient store failure must not cost the voter a one-time code.
                    cond.restore(eid, proof);
                    return Err(e.into());
                }
            };
        if stored_voter != *voter_id {
            return Err(IssueError::AlreadyIssued);
        }
        if !(1..=MAX_CENSUS_WEIGHT).contains(&stored_weight) {
            return Err(IssueError::Store(StoreError(
                "stored weight out of range".into(),
            )));
        }
        self.key
            .sign_credential(eid, voter_id, stored_weight, &mut os_rng())
            .map_err(|_| IssueError::Signing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allowlist::Allowlist;
    use crate::condition::{Grant, Identity};

    const EID: ElectionId = [0x11; 32];
    const V1: VoterId = [0x21; 32];
    const V2: VoterId = [0x22; 32];

    /// Grants a fixed identity and weight, whatever the proof.
    struct Fixed(Vec<u8>, u64);

    impl Condition for Fixed {
        type Proof = ();
        fn check(&self, _: &ElectionId, _: &()) -> Result<Grant, Denied> {
            Ok(Grant {
                identity: Identity::new(self.0.clone()),
                weight: self.1,
            })
        }
    }

    fn issuer() -> Issuer<MemoryStore> {
        Issuer::new(CspSigningKey::from_seed(&[5; 32]), MemoryStore::new())
    }

    #[test]
    fn issue_then_verify_returns_allowlist_weight() {
        let list = Allowlist::from_csv(EID, "alice@example.org, 7\n").unwrap();
        let is = issuer();
        let c = is
            .issue(&list, &EID, &"Alice@Example.org".to_string(), &V1, None)
            .unwrap();
        assert_eq!(c.verify(&is.public_key(), &EID, &V1), Ok(7));
    }

    #[test]
    fn retry_same_voter_uses_stored_weight() {
        let is = issuer();
        let first = is
            .issue(&Fixed(b"a".to_vec(), 3), &EID, &(), &V1, None)
            .unwrap();
        let again = is
            .issue(&Fixed(b"a".to_vec(), 9), &EID, &(), &V1, None)
            .unwrap();
        assert_eq!(first.verify(&is.public_key(), &EID, &V1), Ok(3));
        assert_eq!(again.verify(&is.public_key(), &EID, &V1), Ok(3));
    }

    #[test]
    fn other_voter_is_already_issued_across_conditions() {
        let list = Allowlist::from_csv(EID, "a\n").unwrap();
        let is = issuer();
        is.issue(&list, &EID, &"a".to_string(), &V1, None).unwrap();
        assert_eq!(
            is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V2, None),
            Err(IssueError::AlreadyIssued)
        );
        assert_eq!(
            is.issue(&list, &EID, &"a".to_string(), &V2, None),
            Err(IssueError::AlreadyIssued)
        );
    }

    #[test]
    fn same_identity_in_another_election_is_independent() {
        let is = issuer();
        let other = [0x33; 32];
        is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V1, None)
            .unwrap();
        assert!(
            is.issue(&Fixed(b"a".to_vec(), 1), &other, &(), &V2, None)
                .is_ok()
        );
    }

    #[test]
    fn identity_length_limits() {
        let is = issuer();
        for len in [0usize, 321] {
            assert_eq!(
                is.issue(&Fixed(vec![b'x'; len], 1), &EID, &(), &V1, None),
                Err(IssueError::InvalidIdentity)
            );
        }
        for len in [1usize, 320] {
            assert!(
                is.issue(&Fixed(vec![b'y'; len], 1), &EID, &(), &V1, None)
                    .is_ok()
            );
        }
    }

    #[test]
    fn weight_limits() {
        let is = issuer();
        for w in [0, MAX_CENSUS_WEIGHT + 1] {
            assert_eq!(
                is.issue(&Fixed(b"w".to_vec(), w), &EID, &(), &V1, None),
                Err(IssueError::InvalidWeight(w))
            );
        }
        // A rejected grant binds nothing: the identity is still free for another voter.
        let c = is
            .issue(
                &Fixed(b"w".to_vec(), MAX_CENSUS_WEIGHT),
                &EID,
                &(),
                &V2,
                None,
            )
            .unwrap();
        assert_eq!(c.verify(&is.public_key(), &EID, &V2), Ok(MAX_CENSUS_WEIGHT));
    }

    #[test]
    fn denied_condition_is_reported() {
        let list = Allowlist::from_csv(EID, "a\n").unwrap();
        assert_eq!(
            issuer().issue(&list, &EID, &"b".to_string(), &V1, None),
            Err(IssueError::Denied(Denied::NotEligible))
        );
    }

    #[test]
    fn store_error_is_passed_through() {
        struct Broken;
        impl IssuanceStore for Broken {
            fn bind(
                &self,
                _: &ElectionId,
                _: &[u8; 32],
                _: &VoterId,
                _: u64,
                _: Option<u32>,
            ) -> Result<Bound, StoreError> {
                Err(StoreError("down".into()))
            }
        }
        let is = Issuer::new(CspSigningKey::from_seed(&[5; 32]), Broken);
        assert_eq!(
            is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V1, None),
            Err(IssueError::Store(StoreError("down".into())))
        );
    }

    #[test]
    fn stored_weight_out_of_range_is_refused() {
        struct Zero;
        impl IssuanceStore for Zero {
            fn bind(
                &self,
                _: &ElectionId,
                _: &[u8; 32],
                v: &VoterId,
                _: u64,
                _: Option<u32>,
            ) -> Result<Bound, StoreError> {
                Ok(Bound::Stored(*v, 0))
            }
        }
        let is = Issuer::new(CspSigningKey::from_seed(&[5; 32]), Zero);
        assert_eq!(
            is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V1, None),
            Err(IssueError::Store(StoreError(
                "stored weight out of range".into()
            )))
        );
    }

    #[test]
    fn concurrent_issue_yields_exactly_one_credential() {
        let is = issuer();
        let cond = Fixed(b"shared".to_vec(), 1);
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0u8..32)
                .map(|i| {
                    let (is, cond) = (&is, &cond);
                    s.spawn(move || is.issue(cond, &EID, &(), &[i; 32], None))
                })
                .collect();
            handles.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(IssueError::AlreadyIssued)))
                .count(),
            31
        );
    }
}

#[cfg(test)]
mod cap_tests {
    use super::*;
    use crate::condition::{Grant, Identity};

    const EID: ElectionId = [0x11; 32];

    /// Grants the identity named by the proof, weight 1.
    struct Named;

    impl Condition for Named {
        type Proof = u8;
        fn check(&self, _: &ElectionId, proof: &u8) -> Result<Grant, Denied> {
            Ok(Grant {
                identity: Identity::new(vec![b'i', *proof]),
                weight: 1,
            })
        }
    }

    fn issuer() -> Issuer<MemoryStore> {
        Issuer::new(CspSigningKey::from_seed(&[5; 32]), MemoryStore::new())
    }

    /// With a cap of 3 the fourth identity is refused, a retry of a bound identity still gets
    /// its credential, and another election has its own count.
    #[test]
    fn cap_refuses_the_next_identity_and_keeps_retries() {
        let is = issuer();
        for i in 0..3u8 {
            is.issue(&Named, &EID, &i, &[i; 32], Some(3)).unwrap();
        }
        assert_eq!(
            is.issue(&Named, &EID, &3, &[3; 32], Some(3)),
            Err(IssueError::CapReached)
        );
        let again = is.issue(&Named, &EID, &1, &[1; 32], Some(3)).unwrap();
        assert_eq!(again.verify(&is.public_key(), &EID, &[1; 32]), Ok(1));
        assert_eq!(
            is.issue(&Named, &EID, &1, &[9; 32], Some(3)),
            Err(IssueError::AlreadyIssued)
        );
        assert!(is.issue(&Named, &[0x12; 32], &3, &[3; 32], Some(3)).is_ok());
        assert!(is.issue(&Named, &EID, &3, &[3; 32], None).is_ok());
    }

    /// 32 identities race for a cap of 5: exactly 5 bind.
    #[test]
    fn concurrent_issuance_at_the_cap_binds_exactly_the_cap() {
        let is = issuer();
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0u8..32)
                .map(|i| {
                    let is = &is;
                    s.spawn(move || is.issue(&Named, &EID, &i, &[i; 32], Some(5)))
                })
                .collect();
            handles.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 5);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(IssueError::CapReached)))
                .count(),
            27
        );
    }
}
