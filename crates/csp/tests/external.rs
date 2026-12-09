//! AC11: a consumer implements `Condition` and `IssuanceStore` using only the public API.
use std::collections::HashMap;
use std::sync::Mutex;

use csp::{
    Bound, Condition, CspSigningKey, Denied, Grant, Identity, IssuanceStore, IssueError, Issuer,
    StoreError,
};
use wardens_protocol::{ElectionId, VoterId};

const EID: ElectionId = [0x44; 32];

/// Accepts the token "open-sesame" for one election and names every holder "member-1".
struct Token;

impl Condition for Token {
    type Proof = String;
    fn check(&self, eid: &ElectionId, proof: &String) -> Result<Grant, Denied> {
        if *eid != EID {
            return Err(Denied::NotEligible);
        }
        if proof != "open-sesame" {
            return Err(Denied::BadProof);
        }
        Ok(Grant {
            identity: Identity::new("member-1"),
            weight: 5,
        })
    }
}

type Bindings = HashMap<(ElectionId, [u8; 32]), (VoterId, u64)>;

/// No cap: this store binds every identity.
#[derive(Default)]
struct MapStore(Mutex<Bindings>);

impl IssuanceStore for MapStore {
    fn bind(
        &self,
        eid: &ElectionId,
        identity_key: &[u8; 32],
        voter_id: &VoterId,
        weight: u64,
        _cap: Option<u32>,
    ) -> Result<Bound, StoreError> {
        let mut map = self.0.lock().map_err(|e| StoreError(e.to_string()))?;
        let (v, w) = *map
            .entry((*eid, *identity_key))
            .or_insert((*voter_id, weight));
        Ok(Bound::Stored(v, w))
    }
}

#[test]
fn external_condition_and_store_issue_and_verify() {
    let issuer = Issuer::new(CspSigningKey::from_seed(&[9; 32]), MapStore::default());
    let voter: VoterId = [0x55; 32];
    let token = "open-sesame".to_string();

    let c = issuer.issue(&Token, &EID, &token, &voter, None).unwrap();
    assert_eq!(c.verify(&issuer.public_key(), &EID, &voter), Ok(5));

    let again = issuer.issue(&Token, &EID, &token, &voter, None).unwrap();
    assert_eq!(again.verify(&issuer.public_key(), &EID, &voter), Ok(5));

    assert_eq!(
        issuer.issue(&Token, &EID, &token, &[0x66; 32], None),
        Err(IssueError::AlreadyIssued)
    );
    assert_eq!(
        issuer.issue(&Token, &EID, &"nope".to_string(), &voter, None),
        Err(IssueError::Denied(Denied::BadProof))
    );
}
