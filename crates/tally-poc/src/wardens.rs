//! The wardens tally-proof traits v2 (`wardens_protocol::tally_proof`) over relation v2. `eid`,
//! the lane count, `ν` and `θ` come from the signed params; the hub and the SDK rebuild the
//! flagged entries, the zero entries and the freeze digest from their own copies before `verify`.

use wardens_crypto::{Digest, Fp, SharedKey};
use wardens_protocol::params::MAX_SELECTION_ENTRIES;
use wardens_protocol::tally_proof::{self, TallyProofError, TallyStatement};
use zeroize::Zeroizing;

use crate::native::BallotPublic;
use crate::v2::{
    LogEntry, TallyParams, TallyProver, TallyPublic, TallySecrets, TallyVerifier, ZeroEntry,
};

/// Warden side: plug into `WardenConfig::tally_prover`.
pub struct WardensTallyProver;

/// Hub and SDK side: plug into `HubConfig::tally_verifier` and the SDK's `Verifiers::tally`.
pub struct WardensTallyVerifier;

/// Relation v2's public side of `st`: the log rebuilt from the flagged entries (positions `k`
/// strictly increasing), every missing position excluded with a placeholder the relation never
/// reads, and the zero entries with their dealers and nonces, which the relation checks.
struct Inputs {
    params: TallyParams,
    log: Vec<LogEntry>,
    excluded: Vec<u32>,
    zeros: Vec<ZeroEntry>,
    sum: Vec<u64>,
}

fn ballot(e: &tally_proof::TallyEntry) -> BallotPublic {
    BallotPublic {
        ctx: e.ctx,
        e: e.e.iter().map(|x| x.value()).collect(),
        h: e.h,
    }
}

fn inputs(st: &TallyStatement<'_>, sums: &[Fp]) -> Result<Inputs, String> {
    let p = st.params;
    if st.index == 0 || st.index > p.nu {
        return Err(format!("warden index {} outside the committee", st.index));
    }
    let lanes = usize::from(p.num_fields);
    let mut log = Vec::with_capacity(st.entries.len());
    let mut excluded = Vec::new();
    for f in st.entries {
        // Bounds the placeholders below by the protocol's log cap.
        if f.k >= MAX_SELECTION_ENTRIES {
            return Err("entry position beyond the log cap".into());
        }
        let k = usize::try_from(f.k).map_err(|_| "entry position overflows".to_string())?;
        if k < log.len() {
            return Err("entry positions are not strictly increasing".into());
        }
        while log.len() < k {
            excluded.push(u32::try_from(log.len()).map_err(|_| "log too long".to_string())?);
            log.push(LogEntry {
                ballot: BallotPublic {
                    ctx: [0; 32],
                    e: vec![0; lanes],
                    h: [0; 32],
                },
                flag: 0,
            });
        }
        log.push(LogEntry {
            ballot: ballot(&f.entry),
            flag: f.flag.value(),
        });
    }
    let zeros = (st.zero_entries.iter())
        .map(|z| ZeroEntry {
            dealer: z.dealer,
            nonce: z.nonce,
            ballot: ballot(&z.entry),
        })
        .collect();
    Ok(Inputs {
        params: TallyParams::new(
            p.election_id,
            lanes,
            usize::from(p.nu),
            usize::from(p.theta),
        ),
        log,
        excluded,
        zeros,
        sum: sums.iter().map(|x| x.value()).collect(),
    })
}

impl Inputs {
    fn public<'a>(&'a self, st: &TallyStatement<'_>) -> TallyPublic<'a> {
        TallyPublic {
            warden: st.index,
            freeze: *st.freeze_digest,
            hf: *st.flag_tag,
            log: &self.log,
            excluded: &self.excluded,
            zeros: &self.zeros,
            sum: &self.sum,
        }
    }
}

impl tally_proof::TallyProver for WardensTallyProver {
    fn prove(
        &self,
        st: &TallyStatement<'_>,
        keys: &[SharedKey],
        zero_keys: &[SharedKey],
        flag_key: &Digest,
        sums: &[Fp],
    ) -> Result<Vec<u8>, TallyProofError> {
        let i = inputs(st, sums).map_err(TallyProofError::Prover)?;
        let bytes = |ks: &[SharedKey]| Zeroizing::new(ks.iter().map(|k| *k.as_bytes()).collect());
        let (keys, zero_keys): (Zeroizing<Vec<_>>, Zeroizing<Vec<_>>) =
            (bytes(keys), bytes(zero_keys));
        let kf = Zeroizing::new(*flag_key);
        let s = TallySecrets {
            kf: &kf,
            keys: &keys,
            zero_keys: &zero_keys,
        };
        TallyProver::new(i.params.clone())
            .prove(&i.public(st), &s)
            .map_err(|e| TallyProofError::Prover(e.to_string()))
    }
}

impl tally_proof::TallyVerifier for WardensTallyVerifier {
    fn verify(
        &self,
        st: &TallyStatement<'_>,
        sums: &[Fp],
        proof: &[u8],
    ) -> Result<(), TallyProofError> {
        let i = inputs(st, sums).map_err(TallyProofError::Invalid)?;
        TallyVerifier::new(i.params.clone())
            .verify(&i.public(st), proof)
            .map_err(|e| TallyProofError::Invalid(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use wardens_crypto::{flag_pad, flag_tag, warden_stream};
    use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED, PARAMS_VERSION};
    use wardens_protocol::tally_proof::{
        FlaggedEntry, TallyEntry, TallyProver as _, ZeroEntry as WZero, verify_tally_proof,
    };

    use super::*;
    use crate::v2::native::dealer_handle;

    const NF: u8 = 2;
    const INDEX: u8 = 2;
    const KF: [u8; 32] = [0x4F; 32];

    fn params() -> ElectionParams {
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: [0xE2; 32],
            organizer_nonce: [0; 32],
            nu: 4,
            theta: 2,
            quorum_q: 2,
            num_fields: NF,
            max_value: 1000,
            start: 0,
            end: 600,
            flags: FLAG_VERIFIED,
            organizer_pk: vec![],
            census_root: [0; 32],
            census_size: 4,
            committee: vec![],
            revotes: Default::default(),
        }
    }

    struct Tally {
        entries: Vec<FlaggedEntry>,
        keys: Vec<SharedKey>,
        zero_entries: Vec<WZero>,
        zero_keys: Vec<SharedKey>,
        sums: Vec<Fp>,
    }

    fn entry(key: &SharedKey, ctx: [u8; 32], shares: &[Fp]) -> TallyEntry {
        let (h, mask) = warden_stream(key, &ctx, INDEX, usize::from(NF));
        let e = shares
            .iter()
            .zip(mask.iter())
            .map(|(s, m)| *s + *m)
            .collect();
        TallyEntry { ctx, e, h }
    }

    /// Entries at positions `ks` (the others excluded) with unmasked flags alternating 1, 0, and
    /// two zero entries of dealers 1 and 3; the true sums.
    fn tally(p: &ElectionParams, ks: &[u32]) -> Tally {
        let nf = usize::from(NF);
        let mut sums = vec![Fp::ZERO; nf];
        let (mut entries, mut keys) = (Vec::new(), Vec::new());
        for (n, &k) in ks.iter().enumerate() {
            let key = SharedKey::from_bytes([0x40 + k as u8; 32]);
            let shares: Vec<Fp> = (0..NF).map(|l| Fp::from(k as u8 + 3 * l + 1)).collect();
            let weight = if n % 2 == 0 { Fp::ONE } else { Fp::ZERO };
            for (s, x) in sums.iter_mut().zip(&shares) {
                *s += weight * *x;
            }
            entries.push(FlaggedEntry {
                k,
                entry: entry(&key, [0x80 + k as u8; 32], &shares),
                flag: weight + flag_pad(INDEX, &KF, u64::from(k)),
            });
            keys.push(key);
        }
        let (mut zero_entries, mut zero_keys) = (Vec::new(), Vec::new());
        for d in [1u8, 3] {
            let key = SharedKey::from_bytes([0x20 + d; 32]);
            let t = dealer_handle(&p.election_id, d);
            let ctx = wardens_crypto::ballot_ctx(&p.election_id, &t, &[d; 32]);
            let shares: Vec<Fp> = (0..NF).map(|l| Fp::from(7 * d + l)).collect();
            for (s, x) in sums.iter_mut().zip(&shares) {
                *s += *x;
            }
            zero_entries.push(WZero {
                dealer: d,
                nonce: [d; 32],
                entry: entry(&key, ctx, &shares),
            });
            zero_keys.push(key);
        }
        Tally {
            entries,
            keys,
            zero_entries,
            zero_keys,
            sums,
        }
    }

    fn statement<'a>(
        p: &'a ElectionParams,
        t: &'a Tally,
        fd: &'a Digest,
        tag: &'a Digest,
    ) -> TallyStatement<'a> {
        TallyStatement {
            params: p,
            index: INDEX,
            freeze_digest: fd,
            entries: &t.entries,
            zero_entries: &t.zero_entries,
            flag_tag: tag,
        }
    }

    #[test]
    fn adapter_proves_and_verifies_through_the_wardens_traits() {
        let (p, fd, tag) = (params(), [0xD2; 32], flag_tag(INDEX, &KF));
        // Positions 1 and 4 are excluded, and the log goes on past the last counted entry.
        let t = tally(&p, &[0, 2, 3, 5]);
        let st = statement(&p, &t, &fd, &tag);
        let pv = WardensTallyProver;
        let proof = pv
            .prove(&st, &t.keys, &t.zero_keys, &KF, &t.sums)
            .expect("honest proof");
        let check = |st: &TallyStatement<'_>, sums: &[Fp]| {
            verify_tally_proof(&WardensTallyVerifier, st, sums, &proof)
        };
        check(&st, &t.sums).expect("honest proof verifies");

        let bad = |r: Result<(), TallyProofError>| matches!(r, Err(TallyProofError::Invalid(_)));
        let mut shifted = t.sums.clone();
        shifted[0] += Fp::ONE;
        assert!(bad(check(&st, &shifted)), "sum + 1");
        let other = TallyStatement { index: 3, ..st };
        assert!(bad(check(&other, &t.sums)), "another warden");
        let fd2 = [0xD3; 32];
        assert!(
            bad(check(
                &TallyStatement {
                    freeze_digest: &fd2,
                    ..st
                },
                &t.sums
            )),
            "freeze"
        );
        let tag2 = flag_tag(INDEX, &[0x50; 32]);
        assert!(
            bad(check(
                &TallyStatement {
                    flag_tag: &tag2,
                    ..st
                },
                &t.sums
            )),
            "flag tag"
        );
        let dropped = &t.entries[1..];
        assert!(
            bad(check(
                &TallyStatement {
                    entries: dropped,
                    ..st
                },
                &t.sums
            )),
            "entry dropped"
        );
        let mut moved = t.entries.clone();
        moved[1].k = 1;
        assert!(
            bad(check(
                &TallyStatement {
                    entries: &moved,
                    ..st
                },
                &t.sums
            )),
            "entry moved"
        );
        let mut reflagged = t.entries.clone();
        reflagged[1].flag += Fp::ONE;
        let s = TallyStatement {
            entries: &reflagged,
            ..st
        };
        assert!(bad(check(&s, &t.sums)), "flag changed");
        let zeros = &t.zero_entries[1..];
        let s = TallyStatement {
            zero_entries: zeros,
            ..st
        };
        assert!(
            bad(check(&s, &t.sums)),
            "zero entry dropped (theta - 1 dealers)"
        );
        let mut z = t.zero_entries.clone();
        z[1].dealer = 1;
        let s = TallyStatement {
            zero_entries: &z,
            ..st
        };
        assert!(bad(check(&s, &t.sums)), "a dealer twice");
        z = t.zero_entries.clone();
        z[1].nonce[0] ^= 1;
        let s = TallyStatement {
            zero_entries: &z,
            ..st
        };
        assert!(bad(check(&s, &t.sums)), "a ctx not its dealer's");
        z = t.zero_entries.clone();
        z[1].dealer = 5;
        let s = TallyStatement {
            zero_entries: &z,
            ..st
        };
        assert!(bad(check(&s, &t.sums)), "a dealer above nu");
        let mut other_p = p.clone();
        other_p.election_id = [0xE3; 32];
        assert!(
            bad(check(
                &TallyStatement {
                    params: &other_p,
                    ..st
                },
                &t.sums
            )),
            "election"
        );
        other_p = p.clone();
        other_p.nu = 1;
        assert!(
            bad(check(
                &TallyStatement {
                    params: &other_p,
                    ..st
                },
                &t.sums
            )),
            "index > nu"
        );
        let says = |r: Result<(), TallyProofError>, why: &str| matches!(r, Err(TallyProofError::Invalid(e)) if e.contains(why));
        let r = check(&TallyStatement { index: 0, ..st }, &t.sums);
        assert!(says(r, "outside the committee"), "index 0");
        other_p = p.clone();
        other_p.num_fields = 7;
        assert!(
            bad(check(
                &TallyStatement {
                    params: &other_p,
                    ..st
                },
                &t.sums
            )),
            "lanes > 6"
        );
        let mut back = t.entries.clone();
        back.swap(1, 2);
        let s = TallyStatement {
            entries: &back,
            ..st
        };
        assert!(says(check(&s, &t.sums), "strictly increasing"), "positions");
        let mut far = t.entries.clone();
        far[3].k = MAX_SELECTION_ENTRIES;
        let s = TallyStatement {
            entries: &far,
            ..st
        };
        assert!(says(check(&s, &t.sums), "log cap"), "position at the cap");
        let mut flipped = proof.clone();
        flipped[proof.len() / 2] ^= 1;
        let r = verify_tally_proof(&WardensTallyVerifier, &st, &t.sums, &flipped);
        assert!(bad(r), "bit flip");

        // The prover refuses a false sum, a wrong Kf or a missing key before any STARK work.
        let refused =
            |r: Result<Vec<u8>, TallyProofError>| matches!(r, Err(TallyProofError::Prover(_)));
        assert!(refused(pv.prove(&st, &t.keys, &t.zero_keys, &KF, &shifted)));
        assert!(refused(pv.prove(
            &st,
            &t.keys,
            &t.zero_keys,
            &[0x50; 32],
            &t.sums
        )));
        assert!(refused(pv.prove(
            &st,
            &t.keys[1..],
            &t.zero_keys,
            &KF,
            &t.sums
        )));
        assert!(refused(pv.prove(
            &st,
            &t.keys,
            &t.zero_keys[1..],
            &KF,
            &t.sums
        )));
        let s = TallyStatement { index: 5, ..st };
        assert!(refused(pv.prove(&s, &t.keys, &t.zero_keys, &KF, &t.sums)));
    }
}
