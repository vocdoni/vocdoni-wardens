//! Signature wrappers (D3): SLH-DSA-SHA2-128s for wardens, ML-DSA-65 for organizer and voters.
//! Messages are `"vocdoni-wardens v1 " + tag || 0x00 || body`, signed directly with an empty
//! FIPS 204/205 context and hedged randomness. The only module that touches `slh-dsa`/`ml-dsa`.
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use rand_core::CryptoRng;
use slh_dsa::Sha2_128s;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::hash::DOMAIN_PREFIX;

pub const WARDEN_PK_LEN: usize = 32;
pub const WARDEN_SK_LEN: usize = 64;
pub const WARDEN_SIG_LEN: usize = 7856;
pub const USER_PK_LEN: usize = 1952;
pub const USER_SIG_LEN: usize = 3309;
pub const USER_SEED_LEN: usize = 32;
const SLH_N: usize = 16;

/// `M = "vocdoni-wardens v1 " + tag || 0x00 || body`.
pub fn signing_message(tag: &str, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN_PREFIX.len() + tag.len() + 1 + body.len());
    m.extend_from_slice(DOMAIN_PREFIX.as_bytes());
    m.extend_from_slice(tag.as_bytes());
    m.push(0);
    m.extend_from_slice(body);
    m
}

fn len_err(what: &'static str, expected: usize, got: usize) -> CryptoError {
    CryptoError::InvalidLength {
        what,
        expected,
        got,
    }
}

/// A warden identity key. Zeroized on drop by `slh-dsa` (feature `zeroize`).
pub struct WardenSigningKey(slh_dsa::SigningKey<Sha2_128s>);

impl WardenSigningKey {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> WardenSigningKey {
        WardenSigningKey(slh_dsa::SigningKey::new(rng))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<WardenSigningKey, CryptoError> {
        if bytes.len() != WARDEN_SK_LEN {
            return Err(len_err("warden signing key", WARDEN_SK_LEN, bytes.len()));
        }
        // Every 64-byte string is a key: only the length can be wrong.
        slh_dsa::SigningKey::<Sha2_128s>::try_from(bytes)
            .map(WardenSigningKey)
            .map_err(|_| len_err("warden signing key", WARDEN_SK_LEN, bytes.len()))
    }

    /// The 64-byte encoding; the intermediate stack array is wiped before returning.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut arr = self.0.to_bytes();
        let out = Zeroizing::new(arr.as_slice().to_vec());
        arr.as_mut_slice().zeroize();
        out
    }

    pub fn public_key(&self) -> WardenPublicKey {
        let vk: &slh_dsa::VerifyingKey<Sha2_128s> = self.0.as_ref();
        let mut out = [0u8; WARDEN_PK_LEN];
        out.copy_from_slice(vk.to_bytes().as_slice());
        WardenPublicKey(out)
    }

    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        tag: &str,
        body: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut opt_rand = [0u8; SLH_N];
        rng.fill_bytes(&mut opt_rand);
        // A copy of `body`, which may be non-public (partial sums): wiped after signing.
        let m = Zeroizing::new(signing_message(tag, body));
        self.0
            .try_sign_with_context(&m, &[], Some(&opt_rand))
            .map(|s| s.to_vec())
            .map_err(|_| CryptoError::SigningFailed)
    }
}

impl core::fmt::Debug for WardenSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WardenSigningKey(<redacted>)")
    }
}

/// A warden public key (SLH-DSA-SHA2-128s, 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WardenPublicKey([u8; WARDEN_PK_LEN]);

impl WardenPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<WardenPublicKey, CryptoError> {
        let arr: [u8; WARDEN_PK_LEN] = bytes
            .try_into()
            .map_err(|_| len_err("warden public key", WARDEN_PK_LEN, bytes.len()))?;
        slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&arr[..])
            .map_err(|_| len_err("warden public key", WARDEN_PK_LEN, bytes.len()))?;
        Ok(WardenPublicKey(arr))
    }

    pub fn as_bytes(&self) -> &[u8; WARDEN_PK_LEN] {
        &self.0
    }

    pub fn verify(&self, tag: &str, body: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig.len() != WARDEN_SIG_LEN {
            return Err(CryptoError::InvalidSignatureEncoding);
        }
        let vk = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&self.0[..])
            .map_err(|_| len_err("warden public key", WARDEN_PK_LEN, self.0.len()))?;
        let sig = slh_dsa::Signature::<Sha2_128s>::try_from(sig)
            .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
        let m = signing_message(tag, body);
        vk.try_verify_with_context(&m, &[], &sig)
            .map_err(|_| CryptoError::BadSignature)
    }
}

/// An organizer or voter key (ML-DSA-65). Zeroized on drop by `ml-dsa` (feature `zeroize`).
pub struct UserSigningKey(ml_dsa::SigningKey<MlDsa65>);

impl UserSigningKey {
    pub fn from_seed(seed: &[u8; USER_SEED_LEN]) -> UserSigningKey {
        UserSigningKey(ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*seed).into()))
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> UserSigningKey {
        let mut seed = Zeroizing::new([0u8; USER_SEED_LEN]);
        rng.fill_bytes(seed.as_mut());
        UserSigningKey::from_seed(&seed)
    }

    pub fn public_key(&self) -> UserPublicKey {
        let vk = self.0.expanded_key().verifying_key();
        UserPublicKey(Box::new(vk.encode().into()))
    }

    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        tag: &str,
        body: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        // A copy of `body`, wiped after signing as on the warden path.
        let m = Zeroizing::new(signing_message(tag, body));
        self.0
            .expanded_key()
            .sign_randomized(&m, &[], rng)
            .map(|s| s.encode().to_vec())
            .map_err(|_| CryptoError::SigningFailed)
    }
}

impl core::fmt::Debug for UserSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UserSigningKey(<redacted>)")
    }
}

/// An encoded ML-DSA-65 verifying key (1952 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UserPublicKey(Box<[u8; USER_PK_LEN]>);

impl UserPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<UserPublicKey, CryptoError> {
        let key = bytes
            .try_into()
            .map_err(|_| len_err("user public key", USER_PK_LEN, bytes.len()))?;
        Ok(UserPublicKey(Box::new(key)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn as_array(&self) -> &[u8; USER_PK_LEN] {
        &self.0
    }

    pub fn verify(&self, tag: &str, body: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig.len() != USER_SIG_LEN {
            return Err(CryptoError::InvalidSignatureEncoding);
        }
        UserVerifyingKey::decode(&self.0).verify(tag, body, sig)
    }
}

/// A decoded ML-DSA-65 verifying key. Decoding expands the public matrix, so a key that checks
/// many signatures is decoded once.
#[derive(Clone)]
pub struct UserVerifyingKey(ml_dsa::VerifyingKey<MlDsa65>);

impl UserVerifyingKey {
    pub fn decode(pk: &[u8; USER_PK_LEN]) -> UserVerifyingKey {
        let enc = EncodedVerifyingKey::<MlDsa65>::from(*pk);
        UserVerifyingKey(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc))
    }

    pub fn verify(&self, tag: &str, body: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig)
            .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
        let m = signing_message(tag, body);
        if self.0.verify_with_context(&m, &[], &sig) {
            Ok(())
        } else {
            Err(CryptoError::BadSignature)
        }
    }
}

impl core::fmt::Debug for UserVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UserVerifyingKey(..)")
    }
}
