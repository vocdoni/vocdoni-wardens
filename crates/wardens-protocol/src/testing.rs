//! Test-only proof pairs (feature `test-complaints`) for the selection, the zero packages and
//! tally v2. Each "proof" reveals its witness and the verifier recomputes the whole statement
//! from it, so a wrong statement is refused exactly as a sound proof would refuse it; they hide
//! nothing and are never used outside tests.
use serde::{Deserialize, Serialize};
use wardens_crypto::{
    Digest, EncapsKey, Fp, SharedKey, ballot_ctx, eval_poly, flag_pad, flag_tag, h_secret,
    interpolate_at, os_rng, warden_stream, zero_handle,
};

use crate::ceremony::VerifiedKeySet;
use crate::package::{HandleOpening, build_zero_package, parse_package};
use crate::params::ElectionParams;
use crate::selection::{
    SelectionError, SelectionOutput, SelectionProver, SelectionStatement, SelectionVerifier,
    SelectionWitness, count_selected, selected,
};
use crate::tally_proof::{TallyProofError, TallyProver, TallyStatement, TallyVerifier};
use crate::wire::{decode, encode};
use crate::zero::{ZeroError, ZeroProver, ZeroVerifier};

#[derive(Serialize, Deserialize)]
struct SelectionWitnessProof {
    openings: Vec<HandleOpening>,
    seqs: Vec<u64>,
    flag_keys: Vec<Digest>,
    seed: [u8; 32],
}

/// Coefficient `j` (1-based) of entry `k`'s flag polynomial, from the seed.
fn coeff(seed: &[u8; 32], k: usize, j: u8) -> Fp {
    let d = h_secret("test-flag-coeff", &[seed, &(k as u64).to_le_bytes(), &[j]]);
    let mut c = [0u8; 16];
    c.copy_from_slice(&d[..16]);
    Fp::from_u128_reduced(u128::from_le_bytes(c))
}

/// The flags and `n_selected` the statement and witness give, or why they give none.
fn flags_of(
    st: &SelectionStatement<'_>,
    w: &SelectionWitnessProof,
) -> Result<(Vec<u64>, u32), String> {
    let nu = st.params.nu;
    if w.flag_keys.len() != usize::from(nu) || st.flag_tags.len() != usize::from(nu) {
        return Err("one flag key per warden".into());
    }
    for (i, (kf, tag)) in w.flag_keys.iter().zip(st.flag_tags).enumerate() {
        if flag_tag(u8::try_from(i + 1).unwrap_or(0), kf) != *tag {
            return Err(format!("flag key {} does not give its tag", i + 1));
        }
    }
    let b = selected(st, &w.openings, &w.seqs)
        .ok_or("an opening does not open its handle or roll, or a sequence repeats")?;
    Ok(flags_for(st, w, &b))
}

fn flags_for(
    st: &SelectionStatement<'_>,
    w: &SelectionWitnessProof,
    b: &[bool],
) -> (Vec<u64>, u32) {
    let nu = st.params.nu;
    let mut flags = Vec::with_capacity(b.len() * usize::from(nu));
    for (k, sel) in b.iter().enumerate() {
        let mut poly = vec![if *sel { Fp::ONE } else { Fp::ZERO }];
        poly.extend((1..st.params.theta).map(|j| coeff(&w.seed, k, j)));
        for (i, kf) in (1..=nu).zip(&w.flag_keys) {
            let f = eval_poly(&poly, Fp::from(i)) + flag_pad(i, kf, k as u64);
            flags.push(f.value());
        }
    }
    (flags, count_selected(st.entries, b))
}

/// A dishonest hub's output: flags for the selection `b` instead of the rule's, with the honest
/// witness as the proof (test hooks).
pub fn forge_selection(
    st: &SelectionStatement<'_>,
    w: &SelectionWitness<'_>,
    b: &[bool],
) -> SelectionOutput {
    let proof = SelectionWitnessProof {
        openings: w.openings.to_vec(),
        seqs: w.seqs.to_vec(),
        flag_keys: w.flag_keys.to_vec(),
        seed: *w.seed,
    };
    let (flags, n_selected) = flags_for(st, &proof, b);
    SelectionOutput {
        flags,
        n_selected,
        proof: encode(&proof).unwrap_or_default(),
    }
}

pub struct WitnessSelectionProver;

impl SelectionProver for WitnessSelectionProver {
    fn prove(
        &self,
        st: &SelectionStatement<'_>,
        w: &SelectionWitness<'_>,
    ) -> Result<SelectionOutput, SelectionError> {
        let proof = SelectionWitnessProof {
            openings: w.openings.to_vec(),
            seqs: w.seqs.to_vec(),
            flag_keys: w.flag_keys.to_vec(),
            seed: *w.seed,
        };
        let (flags, n_selected) = flags_of(st, &proof).map_err(SelectionError::Prover)?;
        let proof = encode(&proof).map_err(|e| SelectionError::Prover(e.to_string()))?;
        Ok(SelectionOutput {
            flags,
            n_selected,
            proof,
        })
    }
}

pub struct WitnessSelectionVerifier;

impl SelectionVerifier for WitnessSelectionVerifier {
    fn verify(
        &self,
        st: &SelectionStatement<'_>,
        flags: &[Fp],
        n_selected: u32,
        proof: &[u8],
    ) -> Result<(), SelectionError> {
        let w: SelectionWitnessProof =
            decode(proof).map_err(|e| SelectionError::Invalid(e.to_string()))?;
        let (want, n) = flags_of(st, &w).map_err(SelectionError::Invalid)?;
        let got: Vec<u64> = flags.iter().map(|f| f.value()).collect();
        if got != want || n != n_selected {
            return Err(SelectionError::Invalid("flags or n_selected differ".into()));
        }
        Ok(())
    }
}

/// Deals with [`build_zero_package`]; the proof is the per-warden keys `K_i`.
pub struct WitnessZeroProver;

impl ZeroProver for WitnessZeroProver {
    fn deal(
        &self,
        params: &ElectionParams,
        dealer: u8,
        eks: &[EncapsKey],
    ) -> Result<(Vec<u8>, Vec<u8>), ZeroError> {
        let keys = VerifiedKeySet {
            params: params.clone(),
            params_digest: params.digest(),
            key_set_digest: [0; 32],
            genesis: [0; 32],
            eks: eks.to_vec(),
        };
        let (pkg, w) = build_zero_package(&keys, dealer, &mut os_rng())
            .map_err(|e| ZeroError::Prover(e.to_string()))?;
        let ks: Vec<[u8; 32]> = w.keys.iter().map(|k| *k.as_bytes()).collect();
        let proof = encode(&ks).map_err(|e| ZeroError::Prover(e.to_string()))?;
        Ok((pkg, proof))
    }
}

/// Recomputes every share from the revealed keys: each `h_i` matches, and in every lane the
/// shares lie on a polynomial of degree <= 2(theta - 1) with value 0 at 0.
pub struct WitnessZeroVerifier;

impl ZeroVerifier for WitnessZeroVerifier {
    fn verify(
        &self,
        params: &ElectionParams,
        dealer: u8,
        _eks: &[Vec<u8>],
        package: &[u8],
        proof: &[u8],
    ) -> Result<(), ZeroError> {
        let bad = |why: &str| Err(ZeroError::Invalid(why.into()));
        let pkg = parse_package(params, package).map_err(|e| ZeroError::Invalid(e.to_string()))?;
        if pkg.handle != zero_handle(&params.election_id, dealer) {
            return bad("not the dealer's zero handle");
        }
        let ks: Vec<[u8; 32]> = decode(proof).map_err(|e| ZeroError::Invalid(e.to_string()))?;
        let (nu, nf) = (usize::from(params.nu), usize::from(params.num_fields));
        if ks.len() != nu {
            return bad("one key per warden");
        }
        let ctx = wardens_crypto::ballot_ctx(&pkg.election_id, &pkg.handle, &pkg.nonce);
        let mut shares = Vec::with_capacity(nu);
        for (i, k) in ks.iter().enumerate() {
            let index = u8::try_from(i + 1).unwrap_or(0);
            let (h, mask) = warden_stream(&SharedKey::from_bytes(*k), &ctx, index, nf);
            if Some(&h) != pkg.h.get(i) {
                return bad("h does not match the key");
            }
            let e = pkg.e.get(i * nf..(i + 1) * nf).unwrap_or_default();
            shares.push(
                e.iter()
                    .zip(mask.iter())
                    .map(|(e, m)| *e - *m)
                    .collect::<Vec<_>>(),
            );
        }
        let need = usize::from(params.theta) * 2 - 1;
        for l in 0..nf {
            let pts: Vec<(u8, Fp)> = shares
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let y = s.get(l).copied().unwrap_or(Fp::ZERO);
                    (u8::try_from(i + 1).unwrap_or(0), y)
                })
                .collect();
            let (base, rest) = pts.split_at(need.min(pts.len()));
            let at = |x: Fp| interpolate_at(base, x).map_err(|e| ZeroError::Invalid(e.to_string()));
            if at(Fp::ZERO)? != Fp::ZERO {
                return bad("a lane does not share 0");
            }
            for (x, y) in rest {
                if at(Fp::from(*x))? != *y {
                    return bad("shares are not on one polynomial of degree 2(theta - 1)");
                }
            }
        }
        Ok(())
    }
}

/// Tally v2 "proof" revealing its witness: the freeze digest, `Kf_i`, every entry's key, then
/// every zero entry's key.
pub struct WitnessTallyProver;

impl TallyProver for WitnessTallyProver {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        _sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let mut out = st.freeze_digest.to_vec();
        out.extend_from_slice(flag_key);
        for k in keys.iter().chain(zero_keys) {
            out.extend_from_slice(k.as_bytes());
        }
        Ok(out)
    }
}

pub struct WitnessTallyVerifier;

impl TallyVerifier for WitnessTallyVerifier {
    fn verify(
        &self,
        st: &TallyStatement<'_>,
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError> {
        let bad = |why: &str| Err(TallyProofError::Invalid(why.into()));
        let Some((fd, rest)) = proof.split_first_chunk::<32>() else {
            return bad("short proof");
        };
        let Some((kf, keys)) = rest.split_first_chunk::<32>() else {
            return bad("short proof");
        };
        if fd != st.freeze_digest {
            return bad("proof is for another freeze");
        }
        let kf = *kf;
        if flag_tag(st.index, &kf) != *st.flag_tag {
            return bad("flag key does not give its tag");
        }
        let (keys, rest) = keys.as_chunks::<32>();
        if !rest.is_empty() || keys.len() != st.entries.len() + st.zero_entries.len() {
            return bad("one key per entry");
        }
        // theta..=nu distinct dealers, each zero entry under its dealer's handle and nonce.
        let (p, eid) = (st.params, &st.params.election_id);
        let dealers: std::collections::BTreeSet<u8> =
            st.zero_entries.iter().map(|z| z.dealer).collect();
        if dealers.len() != st.zero_entries.len()
            || dealers.len() < usize::from(p.theta)
            || dealers.iter().any(|d| *d == 0 || *d > p.nu)
        {
            return bad("zero entries need theta..=nu distinct dealers");
        }
        if st
            .zero_entries
            .iter()
            .any(|z| z.entry.ctx != ballot_ctx(eid, &zero_handle(eid, z.dealer), &z.nonce))
        {
            return bad("a zero entry is not under its dealer's handle");
        }
        let nf = usize::from(st.params.num_fields);
        let mut total = vec![Fp::ZERO; nf];
        let all = st
            .entries
            .iter()
            .map(|e| (&e.entry, Some((e.k, e.flag))))
            .chain(st.zero_entries.iter().map(|z| (&z.entry, None)));
        for ((entry, flag), k) in all.zip(keys) {
            let (h, mask) = warden_stream(&SharedKey::from_bytes(*k), &entry.ctx, st.index, nf);
            if h != entry.h {
                return bad("h does not match the key");
            }
            let f = flag.map_or(Fp::ONE, |(k, f)| f - flag_pad(st.index, &kf, u64::from(k)));
            for ((t, e), m) in total.iter_mut().zip(&entry.e).zip(mask.iter()) {
                *t += f * (*e - *m);
            }
        }
        if total != sums {
            return bad("sum does not match the entries");
        }
        Ok(())
    }
}
