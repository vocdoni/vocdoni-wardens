//! The wardens tally-proof traits (`wardens_protocol::tally_proof`) over this crate's proof.
//! `eid` and the lane count `L = num_fields` come from the signed params; the hub and the SDK
//! rebuild the entries and the counted-set digest from their own log before calling `verify`.
// Relation v1 until the integration task moves this adapter to v2 and drops this allow; v1
// must not back verified elections after that.
#![allow(deprecated)]

use wardens_crypto::{Digest, Fp, SharedKey};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::tally_proof::{self, TallyEntry, TallyProofError};
use zeroize::Zeroizing;

use crate::chunk::{TallyParams, TallyProver, TallyVerifier};
use crate::native::BallotPublic;

/// Warden side: plug into `WardenConfig::tally_prover`.
pub struct WardensTallyProver;

/// Hub and SDK side: plug into `HubConfig::tally_verifier` and `verify_verified_election`.
pub struct WardensTallyVerifier;

/// The election side and the entries in this crate's types. Refuses an index outside the
/// committee; lanes, lengths and canonical values are left to `TallyParams::check`.
fn inputs(
    params: &ElectionParams,
    index: u8,
    entries: &[TallyEntry],
    sums: &[Fp],
) -> Result<(TallyParams, Vec<BallotPublic>, Vec<u64>), String> {
    if index == 0 || index > params.nu {
        return Err(format!("warden index {index} outside the committee"));
    }
    let tp = TallyParams::new(params.election_id, usize::from(params.num_fields));
    let ballots = entries
        .iter()
        .map(|t| BallotPublic {
            ctx: t.ctx,
            e: t.e.iter().map(|x| x.value()).collect(),
            h: t.h,
        })
        .collect();
    Ok((tp, ballots, sums.iter().map(|x| x.value()).collect()))
}

impl tally_proof::TallyProver for WardensTallyProver {
    fn prove(
        &self,
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        keys: &[SharedKey],
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let (tp, ballots, sum) =
            inputs(params, index, entries, sums).map_err(TallyProofError::Prover)?;
        let keys = Zeroizing::new(keys.iter().map(|k| *k.as_bytes()).collect::<Vec<_>>());
        TallyProver::new(tp)
            .prove(index, counted_set_digest, &ballots, &keys, &sum)
            .map_err(|e| TallyProofError::Prover(e.to_string()))
    }
}

impl tally_proof::TallyVerifier for WardensTallyVerifier {
    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        counted_set_digest: &Digest,
        entries: &[TallyEntry],
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError> {
        let (tp, ballots, sum) =
            inputs(params, index, entries, sums).map_err(TallyProofError::Invalid)?;
        TallyVerifier::new(tp)
            .verify(index, counted_set_digest, &ballots, &sum, proof)
            .map_err(|e| TallyProofError::Invalid(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use wardens_crypto::warden_stream;
    use wardens_protocol::params::{FLAG_VERIFIED, PARAMS_VERSION};
    use wardens_protocol::tally_proof::{TallyProver as _, verify_tally_proof};

    use super::*;

    const NF: u8 = 2;

    fn params() -> ElectionParams {
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: [0xE2; 32],
            organizer_nonce: [0; 32],
            nu: 5,
            theta: 3,
            quorum_q: 3,
            num_fields: NF,
            max_value: 1000,
            start: 0,
            end: 600,
            flags: FLAG_VERIFIED,
            organizer_pk: vec![],
            census_root: [0; 32],
            census_size: 4,
            committee: vec![],
        }
    }

    /// Warden `index`'s entries, keys and true sums for `n` ballots.
    fn tally(index: u8, n: u8) -> (Vec<TallyEntry>, Vec<SharedKey>, Vec<Fp>) {
        let nf = usize::from(NF);
        let mut sums = vec![Fp::ZERO; nf];
        let mut entries = Vec::new();
        let mut keys = Vec::new();
        for v in 0..n {
            let key = SharedKey::from_bytes([0x40 + v; 32]);
            let ctx = [0x80 + v; 32];
            let (h, mask) = warden_stream(&key, &ctx, index, nf);
            let e: Vec<Fp> = (0..NF).map(|l| Fp::from(v + 3 * l)).collect();
            for ((s, e), m) in sums.iter_mut().zip(&e).zip(mask.iter()) {
                *s += *e - *m;
            }
            entries.push(TallyEntry { ctx, e, h });
            keys.push(key);
        }
        (entries, keys, sums)
    }

    #[test]
    fn adapter_proves_and_verifies_through_the_wardens_traits() {
        let (p, d) = (params(), [0xD2; 32]);
        let (entries, keys, sums) = tally(2, 3);
        let proof = WardensTallyProver
            .prove(&p, 2, &d, &entries, &keys, &sums)
            .expect("honest proof");
        let check = |p: &ElectionParams, i: u8, d: &Digest, e: &[TallyEntry], s: &[Fp]| {
            verify_tally_proof(&WardensTallyVerifier, p, i, d, e, s, &proof)
        };
        check(&p, 2, &d, &entries, &sums).expect("honest proof verifies");

        let mut shifted = sums.clone();
        shifted[0] += Fp::from(1u8);
        let bad = |r: Result<(), TallyProofError>| matches!(r, Err(TallyProofError::Invalid(_)));
        assert!(bad(check(&p, 2, &d, &entries, &shifted)), "sum + 1");
        assert!(bad(check(&p, 3, &d, &entries, &sums)), "another warden");
        assert!(bad(check(&p, 2, &[0xD3; 32], &entries, &sums)), "digest");
        assert!(bad(check(&p, 2, &d, &entries[1..], &sums)), "entry dropped");
        let mut other = p.clone();
        other.election_id = [0xE3; 32];
        assert!(bad(check(&other, 2, &d, &entries, &sums)), "election");
        other = p.clone();
        other.nu = 1;
        assert!(bad(check(&other, 2, &d, &entries, &sums)), "index > nu");
        other = p.clone();
        other.num_fields = 7;
        assert!(bad(check(&other, 2, &d, &entries, &sums)), "lanes > 6");

        // The prover refuses a false sum or a missing key natively, before any STARK work.
        let refused =
            |r: Result<Vec<u8>, TallyProofError>| matches!(r, Err(TallyProofError::Prover(_)));
        let pv = WardensTallyProver;
        assert!(refused(pv.prove(&p, 2, &d, &entries, &keys, &shifted)));
        assert!(refused(pv.prove(&p, 2, &d, &entries, &keys[1..], &sums)));
        assert!(refused(pv.prove(&p, 0, &d, &entries, &keys, &sums)));
        assert!(refused(pv.prove(&p, 2, &d, &[], &[], &[Fp::ZERO; 2])));
    }
}
