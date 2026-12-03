//! Credential issuance with an atomic one-per-identity store.
use std::collections::HashMap;
use std::sync::Mutex;

use wardens_crypto::{h, os_rng};

use crate::condition::{Condition, Denied, ElectionId, MAX_WEIGHT, VoterId};
use crate::credential::{Credential, CspPublicKey, CspSigningKey, IDENTITY_TAG};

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
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("signing failed")]
    Signing,
}

/// Remembers which voter_id and weight each identity was bound to, per election.
pub trait IssuanceStore: Send + Sync {
    /// Atomically insert (eid, identity_key) -> (voter_id, weight) if absent and return what is
    /// stored after the call (the new pair, or the pair that was already there). Must be
    /// linearizable across all callers sharing the store; over a SQL DB: one transaction with a
    /// unique key on (eid, identity_key).
    fn bind(
        &self,
        eid: &ElectionId,
        identity_key: &[u8; 32],
        voter_id: &VoterId,
        weight: u64,
    ) -> Result<(VoterId, u64), StoreError>;
}

type Bindings = HashMap<(ElectionId, [u8; 32]), (VoterId, u64)>;

/// Mutex over a HashMap. Not durable: a restart forgets every binding and allows a second
/// credential per identity. Tests and demos only.
#[derive(Debug, Default)]
pub struct MemoryStore {
    bindings: Mutex<Bindings>,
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
    ) -> Result<(VoterId, u64), StoreError> {
        let mut map = self.bindings.lock().unwrap_or_else(|p| p.into_inner());
        Ok(*map
            .entry((*eid, *identity_key))
            .or_insert((*voter_id, weight)))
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
    /// voter_id returns a fresh credential with the stored weight; another voter_id is refused.
    pub fn issue<C: Condition>(
        &self,
        cond: &C,
        eid: &ElectionId,
        proof: &C::Proof,
        voter_id: &VoterId,
    ) -> Result<Credential, IssueError> {
        let grant = cond.check(eid, proof)?;
        let identity = grant.identity.as_bytes();
        if !IDENTITY_LEN.contains(&identity.len()) {
            return Err(IssueError::InvalidIdentity);
        }
        if !(1..=MAX_WEIGHT).contains(&grant.weight) {
            return Err(IssueError::InvalidWeight(grant.weight));
        }
        let identity_key = h(IDENTITY_TAG, &[identity]);
        let (stored_voter, stored_weight) =
            self.store
                .bind(eid, &identity_key, voter_id, grant.weight)?;
        if stored_voter != *voter_id {
            return Err(IssueError::AlreadyIssued);
        }
        if !(1..=MAX_WEIGHT).contains(&stored_weight) {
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
            .issue(&list, &EID, &"Alice@Example.org".to_string(), &V1)
            .unwrap();
        assert_eq!(c.verify(&is.public_key(), &EID, &V1), Ok(7));
    }

    #[test]
    fn retry_same_voter_uses_stored_weight() {
        let is = issuer();
        let first = is.issue(&Fixed(b"a".to_vec(), 3), &EID, &(), &V1).unwrap();
        let again = is.issue(&Fixed(b"a".to_vec(), 9), &EID, &(), &V1).unwrap();
        assert_eq!(first.verify(&is.public_key(), &EID, &V1), Ok(3));
        assert_eq!(again.verify(&is.public_key(), &EID, &V1), Ok(3));
    }

    #[test]
    fn other_voter_is_already_issued_across_conditions() {
        let list = Allowlist::from_csv(EID, "a\n").unwrap();
        let is = issuer();
        is.issue(&list, &EID, &"a".to_string(), &V1).unwrap();
        assert_eq!(
            is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V2),
            Err(IssueError::AlreadyIssued)
        );
        assert_eq!(
            is.issue(&list, &EID, &"a".to_string(), &V2),
            Err(IssueError::AlreadyIssued)
        );
    }

    #[test]
    fn same_identity_in_another_election_is_independent() {
        let is = issuer();
        let other = [0x33; 32];
        is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V1).unwrap();
        assert!(is.issue(&Fixed(b"a".to_vec(), 1), &other, &(), &V2).is_ok());
    }

    #[test]
    fn identity_length_limits() {
        let is = issuer();
        for len in [0usize, 321] {
            assert_eq!(
                is.issue(&Fixed(vec![b'x'; len], 1), &EID, &(), &V1),
                Err(IssueError::InvalidIdentity)
            );
        }
        for len in [1usize, 320] {
            assert!(is.issue(&Fixed(vec![b'y'; len], 1), &EID, &(), &V1).is_ok());
        }
    }

    #[test]
    fn weight_limits() {
        let is = issuer();
        for w in [0, MAX_WEIGHT + 1] {
            assert_eq!(
                is.issue(&Fixed(b"w".to_vec(), w), &EID, &(), &V1),
                Err(IssueError::InvalidWeight(w))
            );
        }
        // A rejected grant binds nothing: the identity is still free for another voter.
        let c = is
            .issue(&Fixed(b"w".to_vec(), MAX_WEIGHT), &EID, &(), &V2)
            .unwrap();
        assert_eq!(c.verify(&is.public_key(), &EID, &V2), Ok(MAX_WEIGHT));
    }

    #[test]
    fn denied_condition_is_reported() {
        let list = Allowlist::from_csv(EID, "a\n").unwrap();
        assert_eq!(
            issuer().issue(&list, &EID, &"b".to_string(), &V1),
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
            ) -> Result<(VoterId, u64), StoreError> {
                Err(StoreError("down".into()))
            }
        }
        let is = Issuer::new(CspSigningKey::from_seed(&[5; 32]), Broken);
        assert_eq!(
            is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V1),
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
            ) -> Result<(VoterId, u64), StoreError> {
                Ok((*v, 0))
            }
        }
        let is = Issuer::new(CspSigningKey::from_seed(&[5; 32]), Zero);
        assert_eq!(
            is.issue(&Fixed(b"a".to_vec(), 1), &EID, &(), &V1),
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
                    s.spawn(move || is.issue(cond, &EID, &(), &[i; 32]))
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
