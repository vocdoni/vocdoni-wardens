//! The wardens selection traits (`wardens_protocol::selection`) over this crate's proof. Every
//! checker rebuilds the statement from its own log, X, the rolls and the signed flag tags; the
//! hub's intake sequence numbers stay private.

use std::sync::atomic::Ordering;

use wardens_crypto::Fp;
use wardens_protocol::selection::{
    self, SelectionError as WError, SelectionOutput, SelectionStatement, SelectionWitness,
};
use zeroize::{Zeroize, Zeroizing};

use crate::native::{Opening, SelectionPublic, SelectionWitness as Witness, masked_flags, select};
use crate::proof::{prove_selection, verify_selection};

/// Hub side: plug into `HubConfig::selection_prover`.
pub struct WardensSelectionProver;

/// Warden and SDK side: plug into `WardenConfig::selection_verifier` and `Verifiers::selection`.
pub struct WardensSelectionVerifier;

/// The relation's public side of `st` with `flags`; X as ascending entry indices.
fn public(
    st: &SelectionStatement<'_>,
    flags: Vec<u64>,
    min_selected: u64,
) -> Result<SelectionPublic, String> {
    let excluded = (st.entries.iter().enumerate())
        .filter(|(_, e)| e.excluded)
        .map(|(k, _)| u32::try_from(k).map_err(|_| "log too long".to_string()))
        .collect::<Result<_, _>>()?;
    Ok(SelectionPublic {
        eid: st.params.election_id,
        handles: st.entries.iter().map(|e| e.handle).collect(),
        excluded,
        census: st.census.to_vec(),
        dummies: st.dummies.to_vec(),
        nu: st.params.nu,
        theta: st.params.theta,
        flag_tags: st.flag_tags.to_vec(),
        flags,
        min_selected,
    })
}

/// Each `seq_k` replaced by its rank among all of them: the relation takes 32-bit numbers and
/// only their order within a voter matters. Equal numbers keep equal ranks.
fn ranks(seqs: &[u64]) -> Result<Vec<u32>, String> {
    let mut order: Vec<usize> = (0..seqs.len()).collect();
    order.sort_unstable_by_key(|&k| seqs[k]);
    let mut out = vec![0u32; seqs.len()];
    let mut rank = 0u32;
    for (r, w) in order.iter().enumerate() {
        if r > 0 && seqs[*w] != seqs[order[r - 1]] {
            rank = u32::try_from(r).map_err(|_| "log too long".to_string())?;
        }
        out[*w] = rank;
    }
    Ok(out)
}

impl selection::SelectionProver for WardensSelectionProver {
    /// `min_selected` is left to the callers (hub, freeze, SDK); `cancel` is read before and after
    /// proving, which is not interruptible.
    fn prove(
        &self,
        st: &SelectionStatement<'_>,
        w: &SelectionWitness<'_>,
    ) -> Result<SelectionOutput, WError> {
        let fail = |e: String| WError::Prover(e);
        let cancelled = || w.cancel.load(Ordering::Relaxed);
        if cancelled() {
            return Err(WError::Cancelled);
        }
        let n = st.entries.len();
        if w.openings.len() != n || w.seqs.len() != n {
            return Err(fail("one opening and sequence number per entry".into()));
        }
        // The wardens rule refuses any repeated intake number, the relation only a voter's own.
        let mut sorted = Zeroizing::new(w.seqs.to_vec());
        sorted.sort_unstable();
        if sorted.windows(2).any(|p| p[0] == p[1]) {
            return Err(fail("an intake sequence number repeats".into()));
        }
        let nu = usize::from(st.params.nu);
        let zero_flags = vec![
            0;
            n.checked_mul(nu)
                .ok_or_else(|| fail("too many flags".into()))?
        ];
        let mut p = public(st, zero_flags, 0).map_err(fail)?;
        p.check().map_err(|e| fail(e.to_string()))?;
        let wit = Witness {
            openings: (w.openings.iter())
                .map(|o| Opening {
                    voter_id: o.voter_id,
                    rho: o.rho,
                })
                .collect(),
            seqs: ranks(w.seqs).map_err(fail)?,
            flag_keys: w.flag_keys.to_vec(),
            coef_seed: *w.seed,
        };
        let vids = Zeroizing::new(wit.openings.iter().map(|o| o.voter_id).collect::<Vec<_>>());
        if cancelled() {
            return Err(WError::Cancelled);
        }
        let mut s = select(&p, &vids, &wit.seqs).map_err(|e| fail(e.to_string()))?;
        if wit.flag_keys.len() != nu {
            return Err(fail("one flag key per warden".into()));
        }
        p.flags = masked_flags(nu, p.theta(), &wit.flag_keys, &wit.coef_seed, &s.b);
        let n_selected = s.n_selected;
        // Which entries are selected, and the sorted order, are the hub's secrets too.
        s.b.zeroize();
        s.last.zeroize();
        s.dummy.zeroize();
        s.order.zeroize();
        if cancelled() {
            return Err(WError::Cancelled);
        }
        let proof = prove_selection(&p, &wit).map_err(|e| fail(e.to_string()))?;
        if cancelled() {
            return Err(WError::Cancelled);
        }
        Ok(SelectionOutput {
            flags: p.flags,
            n_selected: u32::try_from(n_selected).map_err(|_| fail("n_selected".into()))?,
            proof,
        })
    }
}

impl selection::SelectionVerifier for WardensSelectionVerifier {
    fn verify(
        &self,
        st: &SelectionStatement<'_>,
        flags: &[Fp],
        n_selected: u32,
        proof: &[u8],
    ) -> Result<(), WError> {
        let flags = flags.iter().map(|f| f.value()).collect();
        let p = public(st, flags, 0).map_err(WError::Invalid)?;
        let n = verify_selection(&p, proof).map_err(|e| WError::Invalid(e.to_string()))?;
        if n != u64::from(n_selected) {
            return Err(WError::Invalid(
                "n_selected differs from the proof's".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use wardens_crypto::{flag_pad, flag_tag, interpolate_at};
    use wardens_protocol::package::HandleOpening;
    use wardens_protocol::params::{ElectionParams, FLAG_VERIFIED, PARAMS_VERSION};
    use wardens_protocol::selection::{
        SelectionEntry, SelectionProver as _, selected, verify_selection as check,
    };

    use std::sync::atomic::AtomicBool;

    use super::*;

    const NU: u8 = 4;
    const THETA: u8 = 2;

    fn params(min_selected: u32) -> ElectionParams {
        let mut p = ElectionParams {
            version: PARAMS_VERSION,
            election_id: [0xE5; 32],
            organizer_nonce: [0; 32],
            nu: NU,
            theta: THETA,
            quorum_q: THETA,
            num_fields: 1,
            max_value: 1,
            start: 0,
            end: 600,
            flags: FLAG_VERIFIED,
            organizer_pk: vec![],
            census_root: [0; 32],
            census_size: 3,
            committee: vec![],
            revotes: Default::default(),
        };
        p.revotes.min_selected = min_selected;
        p
    }

    struct Case {
        params: ElectionParams,
        entries: Vec<SelectionEntry>,
        census: Vec<[u8; 32]>,
        dummies: Vec<[u8; 32]>,
        tags: Vec<[u8; 32]>,
        openings: Vec<HandleOpening>,
        seqs: Vec<u64>,
        keys: Vec<[u8; 32]>,
        cancel: AtomicBool,
    }

    impl Case {
        fn statement(&self) -> SelectionStatement<'_> {
            SelectionStatement {
                params: &self.params,
                entries: &self.entries,
                census: &self.census,
                dummies: &self.dummies,
                flag_tags: &self.tags,
            }
        }

        fn witness(&self) -> SelectionWitness<'_> {
            SelectionWitness {
                openings: &self.openings,
                seqs: &self.seqs,
                flag_keys: &self.keys,
                seed: &[0x5E; 32],
                cancel: &self.cancel,
            }
        }
    }

    /// Voters A, B, C and dummy D. Log: A, B, D, A again, C (excluded), B again but with a lower
    /// intake number (a held package logged late), so B's last ballot is entry 1. An intake
    /// number above 2^32 exercises the rank mapping. Selected: entries 1 and 3.
    fn case() -> Case {
        let params = params(2);
        let (a, b, c, d) = ([0x0A; 32], [0x0B; 32], [0x0C; 32], [0x0D; 32]);
        let who = [a, b, d, a, c, b];
        let seqs = [10, 1 << 40, 11, 12, 13, 20];
        let openings: Vec<HandleOpening> = (who.iter().enumerate())
            .map(|(k, v)| HandleOpening {
                voter_id: *v,
                rho: [k as u8 + 1; 32],
            })
            .collect();
        let entries = (openings.iter().enumerate())
            .map(|(k, o)| SelectionEntry {
                handle: o.handle(&params.election_id),
                excluded: k == 4,
            })
            .collect();
        let keys: Vec<[u8; 32]> = (1..=NU).map(|i| [0x70 + i; 32]).collect();
        let tags = (1..=NU).zip(&keys).map(|(i, k)| flag_tag(i, k)).collect();
        Case {
            params,
            entries,
            census: vec![a, b, c],
            dummies: vec![d],
            tags,
            openings,
            seqs: seqs.to_vec(),
            keys,
            cancel: AtomicBool::new(false),
        }
    }

    #[test]
    fn ranks_keep_order_and_repeats() {
        assert_eq!(ranks(&[30, 1 << 40, 5, 30]).unwrap(), vec![1, 3, 0, 1]);
        assert_eq!(ranks(&[]).unwrap(), Vec::<u32>::new());
    }

    #[test]
    fn adapter_proves_and_verifies_through_the_wardens_traits() {
        let c = case();
        let (st, w) = (c.statement(), c.witness());
        let out = WardensSelectionProver
            .prove(&st, &w)
            .expect("honest selection");
        check(&WardensSelectionVerifier, &st, &out).expect("verifies");
        // The wardens rule (RM1): B's last entry by intake order is entry 1, A's entry 3, C's
        // entry 4, which is excluded, so it is selected but not counted.
        let want = selected(&st, &c.openings, &c.seqs).expect("rule");
        assert_eq!(want, vec![false, true, false, true, true, false]);
        assert_eq!(out.n_selected, 2);
        // Each entry's flags share its bit: F_k(0) from theta unmasked flags.
        for (k, e) in c.entries.iter().enumerate() {
            let pts: Vec<(u8, Fp)> = (1..=THETA)
                .map(|i| {
                    let f = out.flag(NU, k, i).unwrap()
                        - flag_pad(i, &c.keys[usize::from(i) - 1], k as u64);
                    (i, f)
                })
                .collect();
            let b = interpolate_at(&pts, Fp::ZERO).unwrap();
            assert_eq!(
                b,
                if want[k] { Fp::ONE } else { Fp::ZERO },
                "entry {k} {e:?}"
            );
        }

        let bad = |r: Result<(), WError>| matches!(r, Err(WError::Invalid(_)));
        let mut o = out.clone();
        o.flags[3] = (Fp::from_canonical(o.flags[3]).unwrap() + Fp::ONE).value();
        assert!(
            bad(check(&WardensSelectionVerifier, &st, &o)),
            "flag changed"
        );
        let o = SelectionOutput {
            n_selected: 3,
            ..out.clone()
        };
        assert!(bad(check(&WardensSelectionVerifier, &st, &o)), "n_selected");
        let mut o = out.clone();
        let mid = o.proof.len() / 2;
        o.proof[mid] ^= 1;
        assert!(bad(check(&WardensSelectionVerifier, &st, &o)), "bit flip");
        let mut x = c.entries.clone();
        x[3].excluded = true;
        let s = SelectionStatement { entries: &x, ..st };
        assert!(bad(check(&WardensSelectionVerifier, &s, &out)), "another X");
        let mut moved = c.entries.clone();
        moved.swap(0, 1);
        let s = SelectionStatement {
            entries: &moved,
            ..st
        };
        assert!(
            bad(check(&WardensSelectionVerifier, &s, &out)),
            "entries swapped"
        );
        let mut tags = c.tags.clone();
        tags[2][0] ^= 1;
        let s = SelectionStatement {
            flag_tags: &tags,
            ..st
        };
        assert!(bad(check(&WardensSelectionVerifier, &s, &out)), "flag tag");
        let s = SelectionStatement {
            flag_tags: &c.tags[1..],
            ..st
        };
        assert!(
            bad(check(&WardensSelectionVerifier, &s, &out)),
            "nu - 1 tags"
        );
        let s = SelectionStatement {
            dummies: &[],
            census: &c.census[..2],
            ..st
        };
        assert!(bad(check(&WardensSelectionVerifier, &s, &out)), "rolls");
        // min_selected is the callers' check (hub, freeze, SDK), so the hub reports
        // BelowMinSelected rather than a refused proof.
        let high = params(3);
        let s = SelectionStatement {
            params: &high,
            ..st
        };
        check(&WardensSelectionVerifier, &s, &out).expect("min_selected is not the proof's");
        let mut other = c.params.clone();
        other.election_id[0] ^= 1;
        let s = SelectionStatement {
            params: &other,
            ..st
        };
        assert!(bad(check(&WardensSelectionVerifier, &s, &out)), "election");

        // The prover refuses what it cannot prove.
        let refused = |r: Result<SelectionOutput, WError>| matches!(r, Err(WError::Prover(_)));
        let pv = WardensSelectionProver;
        let w2 = SelectionWitness {
            openings: &c.openings[1..],
            ..w
        };
        assert!(refused(pv.prove(&st, &w2)), "an opening missing");
        let w2 = SelectionWitness {
            seqs: &c.seqs[1..],
            ..w
        };
        assert!(refused(pv.prove(&st, &w2)), "a sequence number missing");
        let w2 = SelectionWitness {
            flag_keys: &c.keys[1..],
            ..w
        };
        assert!(refused(pv.prove(&st, &w2)), "a flag key missing");
        let mut keys = c.keys.clone();
        keys[0][0] ^= 1;
        let w2 = SelectionWitness {
            flag_keys: &keys,
            ..w
        };
        assert!(refused(pv.prove(&st, &w2)), "a flag key off its tag");
        let mut openings = c.openings.clone();
        openings[2].rho[0] ^= 1;
        let w2 = SelectionWitness {
            openings: &openings,
            ..w
        };
        assert!(refused(pv.prove(&st, &w2)), "an opening off its handle");
        let mut seqs = c.seqs.clone();
        seqs[2] = seqs[1];
        let w2 = SelectionWitness { seqs: &seqs, ..w };
        assert!(
            refused(pv.prove(&st, &w2)),
            "a sequence number of two voters"
        );
        let mut seqs = c.seqs.clone();
        seqs[3] = seqs[0];
        let w2 = SelectionWitness { seqs: &seqs, ..w };
        assert!(
            refused(pv.prove(&st, &w2)),
            "a voter's sequence number twice"
        );
        let s = SelectionStatement {
            census: &c.census[..2],
            ..st
        };
        assert!(refused(pv.prove(&s, &w)), "an id outside the rolls");
        c.cancel.store(true, Ordering::Relaxed);
        let r = pv.prove(&st, &c.witness());
        assert!(matches!(r, Err(WError::Cancelled)), "cancelled");
    }
}
