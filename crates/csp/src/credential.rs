//! The CSP signing key: signs protocol credentials (`wardens_protocol::credential`).
use rand_core::CryptoRng;
use wardens_crypto::{CryptoError, UserSigningKey};
use wardens_protocol::credential::{Credential, CspPublicKey, credential_tuple};
use wardens_protocol::tags::sig as st;
use wardens_protocol::{ElectionId, VoterId};

/// The CSP signing key. Debug is redacted; the seed is zeroized by ml-dsa.
pub struct CspSigningKey(UserSigningKey);

impl CspSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> CspSigningKey {
        CspSigningKey(UserSigningKey::from_seed(seed))
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> CspSigningKey {
        CspSigningKey(UserSigningKey::generate(rng))
    }

    /// The key the organizer puts in the election params (`Eligibility::Csp`).
    pub fn public_key(&self) -> CspPublicKey {
        CspPublicKey::from_user_key(&self.0.public_key())
    }

    /// Signs without checking the weight range (the caller does).
    pub(crate) fn sign_credential<R: CryptoRng + ?Sized>(
        &self,
        eid: &ElectionId,
        voter_id: &VoterId,
        weight: u64,
        rng: &mut R,
    ) -> Result<Credential, CryptoError> {
        let tuple = credential_tuple(eid, voter_id, weight);
        let signature = self.0.sign(st::CSP_CREDENTIAL, &tuple, rng)?;
        Ok(Credential {
            eid: *eid,
            voter_id: *voter_id,
            weight,
            signature,
        })
    }
}

impl core::fmt::Debug for CspSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CspSigningKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::ChaCha20Rng;

    use wardens_crypto::{USER_PK_LEN, USER_SIG_LEN, h};
    use wardens_protocol::credential::{CREDENTIAL_LEN, CredentialError};
    use wardens_protocol::params::MAX_CENSUS_WEIGHT;

    use super::*;

    const EID: ElectionId = [0x11; 32];
    const VID: VoterId = [0x22; 32];

    fn key(b: u8) -> CspSigningKey {
        CspSigningKey::from_seed(&[b; 32])
    }

    fn sign(k: &CspSigningKey, weight: u64) -> Credential {
        k.sign_credential(&EID, &VID, weight, &mut ChaCha20Rng::seed_from_u64(1))
            .unwrap()
    }

    #[test]
    fn sign_then_verify_returns_weight() {
        let k = key(1);
        let c = sign(&k, 7);
        assert_eq!(c.signature.len(), USER_SIG_LEN);
        assert_eq!(c.verify(&k.public_key(), &EID, &VID), Ok(7));
        let back = Credential::from_bytes(&c.to_bytes()).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.verify(&k.public_key(), &EID, &VID), Ok(7));
    }

    #[test]
    fn verify_rejections() {
        let k = key(1);
        let pk = k.public_key();
        let c = sign(&k, 7);
        assert_eq!(
            c.verify(&pk, &[0x12; 32], &VID),
            Err(CredentialError::WrongElection)
        );
        assert_eq!(
            c.verify(&pk, &EID, &[0x23; 32]),
            Err(CredentialError::WrongVoter)
        );
        assert_eq!(
            c.verify(&key(2).public_key(), &EID, &VID),
            Err(CredentialError::BadSignature)
        );
        let mut flipped = c.clone();
        flipped.signature[100] ^= 1;
        assert_eq!(
            flipped.verify(&pk, &EID, &VID),
            Err(CredentialError::BadSignature)
        );
        let mut short = c.clone();
        short.signature.pop();
        assert_eq!(
            short.verify(&pk, &EID, &VID),
            Err(CredentialError::BadSignature)
        );
        // A validly signed but out-of-range weight is refused before the signature check.
        for w in [0, MAX_CENSUS_WEIGHT + 1, u64::MAX] {
            assert_eq!(
                sign(&k, w).verify(&pk, &EID, &VID),
                Err(CredentialError::InvalidWeight)
            );
        }
        // The maximum weight is valid.
        assert_eq!(
            sign(&k, MAX_CENSUS_WEIGHT).verify(&pk, &EID, &VID),
            Ok(MAX_CENSUS_WEIGHT)
        );
        // A weight swapped after signing breaks the signature.
        let mut swapped = c;
        swapped.weight = 8;
        assert_eq!(
            swapped.verify(&pk, &EID, &VID),
            Err(CredentialError::BadSignature)
        );
    }

    #[test]
    fn v1_digest_signature_is_rejected() {
        let k = key(1);
        let digest = h(st::CSP_CREDENTIAL, &[&EID, &VID, &7u64.to_le_bytes()]);
        let signature =
            k.0.sign(
                st::CSP_CREDENTIAL,
                &digest,
                &mut ChaCha20Rng::seed_from_u64(1),
            )
            .unwrap();
        let c = Credential {
            eid: EID,
            voter_id: VID,
            weight: 7,
            signature,
        };
        assert_eq!(
            c.verify(&k.public_key(), &EID, &VID),
            Err(CredentialError::BadSignature)
        );
    }

    #[test]
    fn signature_does_not_cover_another_weight() {
        let k = key(1);
        let mut c = sign(&k, 7);
        c.weight = 8;
        assert_eq!(
            c.verify(&k.public_key(), &EID, &VID),
            Err(CredentialError::BadSignature)
        );
    }

    #[test]
    fn from_bytes_rejects_every_wrong_length() {
        let good = sign(&key(1), 7).to_bytes();
        assert_eq!(good.len(), CREDENTIAL_LEN);
        assert!(Credential::from_bytes(&good).is_ok());
        for len in (0..=CREDENTIAL_LEN + 1).filter(|l| *l != CREDENTIAL_LEN) {
            let mut b = good.clone();
            b.resize(len, 0);
            assert_eq!(
                Credential::from_bytes(&b),
                Err(CredentialError::Length {
                    expected: CREDENTIAL_LEN,
                    got: len
                })
            );
        }
    }

    #[test]
    fn from_bytes_rejects_out_of_range_weight() {
        let mut b = sign(&key(1), 7).to_bytes();
        for w in [0u64, MAX_CENSUS_WEIGHT + 1, u64::MAX] {
            b[64..72].copy_from_slice(&w.to_le_bytes());
            assert_eq!(
                Credential::from_bytes(&b),
                Err(CredentialError::InvalidWeight)
            );
        }
        b[64..72].copy_from_slice(&MAX_CENSUS_WEIGHT.to_le_bytes());
        assert!(Credential::from_bytes(&b).is_ok());
    }

    #[test]
    fn public_key_from_bytes_checks_length() {
        let pk = key(1).public_key();
        assert_eq!(CspPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
        assert_eq!(
            CspPublicKey::from_bytes(&[0; 10]),
            Err(CredentialError::Length {
                expected: USER_PK_LEN,
                got: 10
            })
        );
    }

    #[test]
    fn signing_key_debug_is_redacted() {
        let k = CspSigningKey::from_seed(&[0xAB; 32]);
        let s = format!("{k:?}");
        assert!(!s.contains("abab") && !s.contains("171, 171"), "{s}");
        assert!(!s.to_lowercase().contains("ab, ab"), "{s}");
    }
}
