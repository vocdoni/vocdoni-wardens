//! ML-KEM-768 wrapper (FIPS 203). The only module that touches `ml-kem`.
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const SEED_LEN: usize = 64;
pub const SHARED_KEY_LEN: usize = 32;

/// The per-election warden seed `rho_i` (D2). The only persisted election secret (D8).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KemSeed([u8; SEED_LEN]);

impl KemSeed {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> KemSeed {
        let mut s = KemSeed([0u8; SEED_LEN]);
        rng.fill_bytes(&mut s.0);
        s
    }

    /// Copies `bytes` into a new seed; taken by reference so the caller keeps (and zeroizes)
    /// the only other copy.
    pub fn from_bytes(bytes: &[u8; SEED_LEN]) -> KemSeed {
        let mut s = KemSeed([0u8; SEED_LEN]);
        s.0.copy_from_slice(bytes);
        s
    }

    /// [`KemSeed::from_bytes`] from a slice of exactly `SEED_LEN` bytes (no intermediate copy).
    pub fn from_slice(bytes: &[u8]) -> Result<KemSeed, CryptoError> {
        if bytes.len() != SEED_LEN {
            return Err(CryptoError::InvalidLength {
                what: "kem seed",
                expected: SEED_LEN,
                got: bytes.len(),
            });
        }
        let mut s = KemSeed([0u8; SEED_LEN]);
        s.0.copy_from_slice(bytes);
        Ok(s)
    }

    pub fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for KemSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSeed(<redacted>)")
    }
}

/// The KEM shared secret `K_i`. Never persisted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedKey([u8; SHARED_KEY_LEN]);

impl SharedKey {
    pub fn from_bytes(bytes: [u8; SHARED_KEY_LEN]) -> SharedKey {
        SharedKey(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SHARED_KEY_LEN] {
        &self.0
    }

    fn from_array(k: &ml_kem::array::Array<u8, ml_kem::array::sizes::U32>) -> SharedKey {
        let mut out = [0u8; SHARED_KEY_LEN];
        out.copy_from_slice(k.as_slice());
        SharedKey(out)
    }
}

impl core::fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedKey(<redacted>)")
    }
}

/// `dk_i`, re-derived from `rho_i` when needed; ml-kem zeroizes it on drop (feature `zeroize`).
pub struct KemDecapsKey(DecapsulationKey<MlKem768>);

impl KemDecapsKey {
    pub fn from_seed(seed: &KemSeed) -> KemDecapsKey {
        let mut s = ml_kem::Seed::from(seed.0);
        let dk = DecapsulationKey::<MlKem768>::from_seed(s);
        s.as_mut_slice().zeroize();
        KemDecapsKey(dk)
    }

    pub fn encaps_key(&self) -> EncapsKey {
        EncapsKey(self.0.encapsulation_key().clone())
    }

    /// Total: ML-KEM implicit rejection returns a pseudo-random key for a bad ciphertext.
    pub fn decaps(&self, ct: &Ciphertext) -> SharedKey {
        let ct = ml_kem::ml_kem_768::Ciphertext::from(ct.0);
        let mut k = self.0.decapsulate(&ct);
        let out = SharedKey::from_array(&k);
        k.as_mut_slice().zeroize();
        out
    }
}

impl core::fmt::Debug for KemDecapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemDecapsKey(<redacted>)")
    }
}

/// `ek_i`, validated with the FIPS 203 encapsulation-key check on parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsKey(EncapsulationKey<MlKem768>);

impl EncapsKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<EncapsKey, CryptoError> {
        if bytes.len() != EK_LEN {
            return Err(CryptoError::InvalidLength {
                what: "encapsulation key",
                expected: EK_LEN,
                got: bytes.len(),
            });
        }
        let key =
            ml_kem::kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes).map_err(|_| {
                CryptoError::InvalidLength {
                    what: "encapsulation key",
                    expected: EK_LEN,
                    got: bytes.len(),
                }
            })?;
        EncapsulationKey::<MlKem768>::new(&key)
            .map(EncapsKey)
            .map_err(|_| CryptoError::InvalidEncapsKey)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Fresh-randomness encapsulation (D4 step 3).
    pub fn encaps<R: CryptoRng + ?Sized>(&self, rng: &mut R) -> (Ciphertext, SharedKey) {
        let (ct, mut k) = self.0.encapsulate_with_rng(rng);
        let mut out = [0u8; CT_LEN];
        out.copy_from_slice(ct.as_slice());
        let key = SharedKey::from_array(&k);
        k.as_mut_slice().zeroize();
        (Ciphertext(out), key)
    }
}

/// An ML-KEM-768 ciphertext `ct_i`.
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext([u8; CT_LEN]);

impl Ciphertext {
    pub fn from_slice(bytes: &[u8]) -> Result<Ciphertext, CryptoError> {
        let arr: [u8; CT_LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidLength {
            what: "ciphertext",
            expected: CT_LEN,
            got: bytes.len(),
        })?;
        Ok(Ciphertext(arr))
    }

    pub fn as_bytes(&self) -> &[u8; CT_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Ciphertext({} bytes)", CT_LEN)
    }
}
