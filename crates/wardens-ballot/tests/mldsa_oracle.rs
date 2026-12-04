//! `mldsa_ref::verify_with_witness` against ml-dsa 0.1.2 (accept/reject) and the witness it emits
//! against the relations the STARK tables check.
use ballot::cspvk::CspVk;
use ballot::keccak_ref::{Sponge, keccak_f1600};
use ballot::mldsa_ref::{
    C_TILDE_LEN, GAMMA2, K, MldsaError, MldsaWitness, N, OMEGA, Q, QUOT_BOUND, SIG_LEN, TAU,
    Z_BOUND, credential_message, verify_with_witness, w1_encode,
};
use ballot::rq_ref::{identity_holds_at_roots, identity_holds_schoolbook, lattice_y};
use csp::{
    Condition, Credential, CspPublicKey, CspSigningKey, Denied, ElectionId, Grant, Identity,
    Issuer, MAX_WEIGHT, MemoryStore, credential_tuple,
};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use serde_json::Value;
use wardens_crypto::signing_message;

const VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../vocdoni-wardens/crates/csp/tests/vectors/credential_v2.json"
);

/// Grants whatever identity and weight the proof names.
struct Open;

impl Condition for Open {
    type Proof = (Vec<u8>, u64);
    fn check(&self, _eid: &ElectionId, p: &(Vec<u8>, u64)) -> Result<Grant, Denied> {
        Ok(Grant {
            identity: Identity::new(p.0.clone()),
            weight: p.1,
        })
    }
}

struct Oracle {
    vk: CspVk,
    ml: VerifyingKey<MlDsa65>,
}

impl Oracle {
    fn new(pk: &CspPublicKey) -> Oracle {
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_bytes()).unwrap();
        Oracle {
            vk: CspVk::new(pk).unwrap(),
            ml: VerifyingKey::<MlDsa65>::decode(&enc),
        }
    }

    fn ml_accepts(&self, msg: &[u8], sig: &[u8]) -> bool {
        Signature::<MlDsa65>::try_from(sig).is_ok_and(|s| self.ml.verify_with_context(msg, &[], &s))
    }

    /// Asserts equal accept/reject on the message of `(eid, voter_id, weight)` and returns ours.
    fn check(&self, t: &Tuple, sig: &[u8]) -> Result<MldsaWitness, MldsaError> {
        let msg = credential_message(&t.0, &t.1, t.2);
        let ours = verify_with_witness(&self.vk, &msg, sig);
        assert_ne!(ours.as_ref().err(), Some(&MldsaError::Exhausted));
        assert_eq!(ours.is_ok(), self.ml_accepts(&msg, sig));
        if let Ok(w) = &ours {
            check_witness(&self.vk, &msg, w);
        }
        ours
    }
}

fn lanes_bytes(s: &[u64; 25], n: usize) -> Vec<u8> {
    s.iter().flat_map(|l| l.to_le_bytes()).take(n).collect()
}

fn permuted(s: &[u64; 25]) -> [u64; 25] {
    let mut t = *s;
    keccak_f1600(&mut t);
    t
}

/// `(eid, voter_id, weight)` of a credential.
type Tuple = ([u8; 32], [u8; 32], u64);

fn tuple_of(c: &Credential) -> Tuple {
    (c.eid, c.voter_id, c.weight)
}

/// The relations of T_poly, T_sponge and T_sib, recomputed from the witness alone.
fn check_witness(vk: &CspVk, msg: &[u8], w: &MldsaWitness) {
    assert!(w.z.iter().flatten().all(|v| i64::from(*v).abs() <= Z_BOUND));
    assert!(w.h.iter().flatten().filter(|b| **b).count() <= OMEGA);
    assert_eq!(w.c.iter().filter(|v| **v != 0).count(), TAU);
    assert!(w.c.iter().all(|v| (-1..=1).contains(v)));
    for i in 0..K {
        for m in 0..N {
            let (r1, r0) = (w.r1[i][m], i64::from(w.r0[i][m]));
            assert!(r1 <= 15 && w.w1[i][m] <= 15 && r0.abs() <= GAMMA2);
            assert!(r0 != -GAMMA2 || r1 == 0);
            assert!(w.quot[i][m].abs() <= QUOT_BOUND);
            let d = match (w.h[i][m], r0 > 0) {
                (false, _) => 0,
                (true, true) => 1,
                (true, false) => -1,
            };
            assert_eq!(i64::from(w.w1[i][m]), (i64::from(r1) + d).rem_euclid(16));
        }
    }
    let u = w.u();
    assert_eq!(u, lattice_y(&vk.a_coeff, &vk.t1_2d, &w.z, &w.c));
    assert!(identity_holds_schoolbook(
        &vk.a_coeff,
        &vk.t1_2d,
        &w.z,
        &w.c,
        &u
    ));
    assert!(identity_holds_at_roots(
        &vk.a_eval, &vk.t_eval, &w.z, &w.c, &u
    ));

    // Sponge schedule: two μ blocks, seven c̃' blocks, the SampleInBall block.
    let ins = &w.keccak_inputs;
    assert_eq!(ins.len(), 10);
    let mut mu_xof = Sponge::shake256();
    mu_xof.absorb(&vk.tr);
    mu_xof.absorb(&[0, 0]);
    mu_xof.absorb(msg);
    let mut mu = [0u8; 64];
    mu_xof.squeeze(&mut mu);
    assert_eq!(mu_xof.perm_inputs(), &ins[..2]);
    assert_eq!(mu, w.mu);
    let mut mu_in = vk.tr.to_vec();
    mu_in.extend_from_slice(&[0, 0]);
    mu_in.extend_from_slice(msg);
    assert_eq!(mu_in.len(), 172);
    mu_in.push(0x1F);
    mu_in.resize(2 * 136, 0);
    mu_in[2 * 136 - 1] |= 0x80;
    assert_eq!(lanes_bytes(&ins[0], 136), mu_in[..136]);
    assert!(ins[0][17..].iter().all(|l| *l == 0), "capacity");
    let p0 = permuted(&ins[0]);
    let block1: Vec<u64> = ins[1].iter().zip(&p0).map(|(a, b)| a ^ b).collect();
    assert_eq!(lanes_bytes(&block1.try_into().unwrap(), 136), mu_in[136..]);
    assert_eq!(ins[1][17..], p0[17..], "capacity");
    assert_eq!(lanes_bytes(&permuted(&ins[1]), 64), w.mu);
    let mut stream = w.mu.to_vec();
    stream.extend_from_slice(&w1_encode(&w.w1));
    stream.push(0x1F);
    stream.resize(7 * 136, 0);
    stream[7 * 136 - 1] |= 0x80;
    let mut prev = [0u64; 25];
    for p in 0..7 {
        let block: Vec<u64> = ins[2 + p]
            .iter()
            .zip(prev.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(
            lanes_bytes(&block.try_into().unwrap(), 136),
            stream[136 * p..136 * (p + 1)]
        );
        assert!(
            ins[2 + p][17..]
                .iter()
                .zip(&prev[17..])
                .all(|(a, b)| a == b),
            "capacity"
        );
        prev = permuted(&ins[2 + p]);
    }
    assert_eq!(lanes_bytes(&prev, C_TILDE_LEN), w.c_tilde);
    let mut seed = w.c_tilde.to_vec();
    seed.push(0x1F);
    seed.resize(136, 0);
    seed[135] |= 0x80;
    assert_eq!(lanes_bytes(&ins[9], 136), seed);
    assert!(ins[9][17..].iter().all(|l| *l == 0));
    assert_eq!(lanes_bytes(&permuted(&ins[9]), 136), w.sib.squeeze);
    assert_eq!(w.sib.accepts.iter().filter(|a| **a).count(), TAU);
}

fn load_vector() -> (CspPublicKey, Credential, Value) {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap();
    let hexf = |n: &str| hex::decode(v[n].as_str().unwrap()).unwrap();
    let pk = CspPublicKey::from_bytes(&hexf("public_key")).unwrap();
    let cred = Credential::from_bytes(&hexf("credential")).unwrap();
    (pk, cred, v)
}

#[test]
fn credential_vector_is_accepted() {
    let (pk, cred, v) = load_vector();
    let tuple = credential_tuple(&cred.eid, &cred.voter_id, cred.weight);
    assert_eq!(hex::encode(tuple), v["tuple"].as_str().unwrap());
    let msg = credential_message(&cred.eid, &cred.voter_id, cred.weight);
    assert_eq!(msg.to_vec(), signing_message(csp::CREDENTIAL_TAG, &tuple));
    assert_eq!(hex::encode(msg), v["message"].as_str().unwrap());
    let max = &v["max_weight_vector"];
    let w = max["weight"].as_u64().unwrap();
    assert_eq!(
        hex::encode(credential_message(&cred.eid, &cred.voter_id, w)),
        max["message"].as_str().unwrap()
    );
    let o = Oracle::new(&pk);
    assert!(o.check(&tuple_of(&cred), &cred.signature).is_ok());
}

fn issued(n_keys: u8, per_key: usize) -> Vec<(CspPublicKey, Vec<Credential>)> {
    let mut r = StdRng::seed_from_u64(0x7e57_0006);
    (0..n_keys)
        .map(|k| {
            let issuer = Issuer::new(CspSigningKey::from_seed(&[k + 1; 32]), MemoryStore::new());
            let creds = (0..per_key)
                .map(|n| {
                    let eid: ElectionId = r.random();
                    let vid = r.random();
                    let weight = r.random_range(1..=MAX_WEIGHT);
                    let id = format!("voter-{k}-{n}").into_bytes();
                    issuer.issue(&Open, &eid, &(id, weight), &vid).unwrap()
                })
                .collect();
            (issuer.public_key(), creds)
        })
        .collect()
}

#[test]
fn random_credentials_accept_like_ml_dsa() {
    let mut hint_counts = Vec::new();
    for (pk, creds) in issued(4, 50) {
        let o = Oracle::new(&pk);
        for c in &creds {
            let w = o.check(&tuple_of(c), &c.signature).unwrap();
            hint_counts.push(w.h.iter().flatten().filter(|b| **b).count());
        }
    }
    assert_eq!(hint_counts.len(), 200);
    assert!(hint_counts.iter().all(|h| *h <= OMEGA));
}

#[test]
fn other_key_weight_voter_or_election_are_rejected() {
    let sets = issued(2, 3);
    let (pk_a, creds_a) = &sets[0];
    let (pk_b, _) = &sets[1];
    let ob = Oracle::new(pk_b);
    let oa = Oracle::new(pk_a);
    for c in creds_a {
        assert_eq!(
            ob.check(&tuple_of(c), &c.signature).err(),
            Some(MldsaError::Reject)
        );
        let other = if c.weight == MAX_WEIGHT {
            1
        } else {
            c.weight + 1
        };
        let (mut eid, mut vid) = (c.eid, c.voter_id);
        eid[31] ^= 1;
        vid[0] ^= 0x80;
        for t in [
            (c.eid, c.voter_id, other),
            (c.eid, c.voter_id, c.weight | 1 << 32),
            (c.eid, vid, c.weight),
            (eid, c.voter_id, c.weight),
        ] {
            assert_eq!(oa.check(&t, &c.signature).err(), Some(MldsaError::Reject));
        }
    }
}

#[test]
fn single_bit_mutations_match_ml_dsa() {
    let (pk, cred, _) = load_vector();
    let o = Oracle::new(&pk);
    let tuple = tuple_of(&cred);
    let mut r = StdRng::seed_from_u64(0xb17_f11b);
    let mut decode_errors = 0;
    for n in 0..1000 {
        // Every 10th mutation hits the hint field, where decoding rules matter most.
        let bit = if n % 10 == 0 {
            (SIG_LEN - OMEGA - K) * 8 + r.random_range(0..(OMEGA + K) * 8)
        } else {
            r.random_range(0..SIG_LEN * 8)
        };
        let mut sig = cred.signature.clone();
        sig[bit / 8] ^= 1 << (bit % 8);
        let res = o.check(&tuple, &sig);
        assert!(res.is_err(), "bit {bit}");
        if matches!(res, Err(MldsaError::SigDecode | MldsaError::HintDecode)) {
            decode_errors += 1;
        }
    }
    assert!(decode_errors > 0);
}

/// Overwrites coefficient 0 of z_0 (20 bits at the start of the z field) with `γ1 − z`.
fn with_z0(sig: &[u8], z: i64) -> Vec<u8> {
    let v = (1i64 << 19) - z;
    assert!((0..1 << 20).contains(&v));
    let mut s = sig.to_vec();
    let o = C_TILDE_LEN;
    s[o] = v as u8;
    s[o + 1] = (v >> 8) as u8;
    s[o + 2] = (s[o + 2] & 0xF0) | ((v >> 16) as u8 & 0x0F);
    s
}

#[test]
fn z_bound_matches_ml_dsa_decoding() {
    let (pk, cred, _) = load_vector();
    let o = Oracle::new(&pk);
    let tuple = tuple_of(&cred);
    for z in [Z_BOUND, -Z_BOUND] {
        let sig = with_z0(&cred.signature, z);
        assert!(Signature::<MlDsa65>::try_from(sig.as_slice()).is_ok());
        assert_eq!(o.check(&tuple, &sig).err(), Some(MldsaError::Reject));
    }
    for z in [Z_BOUND + 1, -Z_BOUND - 1, 1 << 19, -(1 << 19) + 1] {
        let sig = with_z0(&cred.signature, z);
        assert!(Signature::<MlDsa65>::try_from(sig.as_slice()).is_err());
        assert_eq!(o.check(&tuple, &sig).err(), Some(MldsaError::SigDecode));
    }
}

#[test]
fn hint_count_and_encoding_match_ml_dsa() {
    let (pk, cred, _) = load_vector();
    let o = Oracle::new(&pk);
    let tuple = tuple_of(&cred);
    let h0 = SIG_LEN - OMEGA - K;
    let with_hints = |idx: &[u8], cuts: [u8; K]| {
        let mut s = cred.signature.clone();
        s[h0..h0 + OMEGA].fill(0);
        s[h0..h0 + idx.len()].copy_from_slice(idx);
        s[h0 + OMEGA..].copy_from_slice(&cuts);
        s
    };
    let idx55: Vec<u8> = (0..55u8).map(|i| i * 4).collect();
    // 55 hints decode (and the signature is then rejected), in both.
    let s55 = with_hints(&idx55, [10, 20, 30, 40, 50, 55]);
    assert!(Signature::<MlDsa65>::try_from(s55.as_slice()).is_ok());
    assert_eq!(o.check(&tuple, &s55).err(), Some(MldsaError::Reject));
    // A 56th hint cannot be encoded: a cut of 56 is a decode error in both.
    let s56 = with_hints(&idx55, [10, 20, 30, 40, 50, 56]);
    assert_eq!(o.check(&tuple, &s56).err(), Some(MldsaError::HintDecode));
    // Non-zero padding, decreasing cuts, repeated index.
    let pad = with_hints(&idx55, [10, 20, 30, 40, 50, 54]);
    assert_eq!(o.check(&tuple, &pad).err(), Some(MldsaError::HintDecode));
    let dec = with_hints(&idx55, [10, 20, 9, 40, 50, 55]);
    assert_eq!(o.check(&tuple, &dec).err(), Some(MldsaError::HintDecode));
    let mut rep = idx55.clone();
    rep[3] = rep[2];
    let rep = with_hints(&rep, [10, 20, 30, 40, 50, 55]);
    assert_eq!(o.check(&tuple, &rep).err(), Some(MldsaError::HintDecode));
    // An index repeated across polynomials is fine (strictness is per polynomial).
    let across = with_hints(&[5, 5], [1, 2, 2, 2, 2, 2]);
    assert_eq!(o.check(&tuple, &across).err(), Some(MldsaError::Reject));
}

#[test]
fn wrong_lengths_are_decode_errors() {
    let (pk, cred, _) = load_vector();
    let o = Oracle::new(&pk);
    let tuple = tuple_of(&cred);
    for len in [0, SIG_LEN - 1, SIG_LEN + 1] {
        let mut sig = cred.signature.clone();
        sig.resize(len, 0);
        assert_eq!(o.check(&tuple, &sig).err(), Some(MldsaError::SigDecode));
    }
    let _ = Q;
}
