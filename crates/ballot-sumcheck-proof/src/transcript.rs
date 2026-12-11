//! Fiat-Shamir transcript (STATEMENT.md "Transcript"). Wraps the crate's `Challenger` with
//! labelled `observe`/`sample` helpers so the prover and verifier absorb in the same order.
//! Every label is a short tag prefixed by the version byte; the label bytes make an out-of-order
//! absorb visible to the matching side.

use p3_blake3::Blake3;
use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::PrimeCharacteristicRing;

use crate::DOMAIN;
use crate::config::{Challenger, Profile};
use crate::field::{F, K};

/// Labelled Fiat-Shamir transcript. Constructed with the profile; the domain string and the
/// profile version byte are absorbed before anything else.
pub struct Transcript {
    ch: Challenger,
}

impl Transcript {
    /// Constructs the transcript for `profile`; absorbs `DOMAIN` and the version byte.
    /// `SerializingChallenger64` only absorbs `F` elements, so bytes are packed 7 per word
    /// with a length prefix to make different byte strings bind to different field slots.
    pub fn new(profile: Profile) -> Self {
        let mut t = Self {
            ch: Challenger::from_hasher(vec![], Blake3),
        };
        t.observe_bytes(DOMAIN.as_bytes());
        t.observe_fp(F::from_u64(u64::from(profile.version)));
        t
    }

    /// Absorbs a textual label (STATEMENT.md "Transcript"). Keeps every sample from drifting
    /// if a round changes.
    pub fn label(&mut self, tag: &'static [u8]) {
        self.observe_bytes(tag);
    }

    /// Absorbs public base-field words (public values are `u64`s in F).
    pub fn observe_fp(&mut self, x: F) {
        self.ch.observe(x);
    }

    pub fn observe_fp_slice(&mut self, xs: &[F]) {
        self.ch.observe_slice(xs);
    }

    pub fn observe_u64(&mut self, x: u64) {
        self.ch.observe(F::from_u64(x));
    }

    /// Absorbs a `K` element as its two base components.
    pub fn observe_k(&mut self, x: K) {
        self.ch.observe_algebra_element(x);
    }

    pub fn observe_k_slice(&mut self, xs: &[K]) {
        self.ch.observe_algebra_slice(xs);
    }

    /// Absorbs a byte string with a length prefix: every 7 bytes pack LE into one `F`, and a
    /// leading length word binds the slice length.
    pub fn observe_bytes(&mut self, xs: &[u8]) {
        self.ch.observe(F::from_u64(xs.len() as u64));
        for chunk in xs.chunks(7) {
            let mut acc = [0u8; 8];
            for (i, &b) in chunk.iter().enumerate() {
                if let Some(cell) = acc.get_mut(i) {
                    *cell = b;
                }
            }
            self.ch.observe(F::from_u64(u64::from_le_bytes(acc)));
        }
    }

    /// Samples one `K` element.
    pub fn sample_k(&mut self) -> K {
        self.ch.sample_algebra_element()
    }

    pub fn sample_k_vec(&mut self, n: usize) -> Vec<K> {
        (0..n).map(|_| self.sample_k()).collect()
    }

    /// Returns the inner challenger (for the PCS stage; `TwoAdicFriPcs::open` wants it).
    pub fn inner(&mut self) -> &mut Challenger {
        &mut self.ch
    }

    /// Absorbs a Merkle commitment (p3's `MerkleCap`) through the inner challenger.
    pub fn observe_commitment(&mut self, c: &crate::wire::Commitment) {
        self.ch.observe(c.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{B4, B16};

    #[test]
    fn same_order_same_samples() {
        let mut a = Transcript::new(B16);
        let mut b = Transcript::new(B16);
        a.label(b"x");
        b.label(b"x");
        a.observe_u64(7);
        b.observe_u64(7);
        assert_eq!(a.sample_k(), b.sample_k());
    }

    #[test]
    fn version_byte_is_bound() {
        let mut a = Transcript::new(B16);
        let mut b = Transcript::new(B4);
        assert_ne!(a.sample_k(), b.sample_k());
    }

    #[test]
    fn different_labels_diverge() {
        let mut a = Transcript::new(B16);
        let mut b = Transcript::new(B16);
        a.label(b"x");
        b.label(b"y");
        assert_ne!(a.sample_k(), b.sample_k());
    }
}
