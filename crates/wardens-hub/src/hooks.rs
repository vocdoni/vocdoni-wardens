//! Test-only hooks (feature `test-hooks`): simulated crash points. Never in default builds.

/// Where the hub simulates a crash. When the point fires the hub sets its dead flag (every
/// session, worker and the scheduler stop, no further DB write) and `HubHandle::crashed`
/// resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HubCrashPoint {
    /// AC-E8: right after a `CustodyOffer` was pushed (batch in flight).
    AfterCustodyOffer,
    /// AC-E19: right after `TallyStart` was pushed (`Closing`).
    AfterTallyStart,
    /// AC-E13(c): right after the first `ExclusionSet` push.
    AfterFirstExclusionPush,
    /// AC-E19: after `ExclusionSet` was pushed to every connected member (`Tallying`).
    AfterExclusionSetPush,
}

#[derive(Clone, Default, Debug)]
pub struct HubHooks {
    pub crash_at: Option<HubCrashPoint>,
    /// Verified elections end the epoch as soon as a submission is queued, so a test can
    /// sequence batches; the clock still ends epochs too.
    pub epoch_per_submission: bool,
    /// Seeds each epoch's draws (dummy counts and picks, intake fill, order) with the number of
    /// submissions taken in so far, so two runs with the same traffic get the same arrangement.
    pub epoch_seed: Option<u64>,
    /// Lowers the election-wide entry cap (`MAX_SELECTION_ENTRIES`), to test at the bound.
    pub entry_cap: Option<usize>,
}

/// A dishonest hub's freeze or selection in a verified election (test-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezeAttack {
    /// The lower half of the committee gets a freeze built without the Ready of the highest
    /// index, the upper half one without the Ready of index 1.
    Split,
    /// The published flags select, for a voter whose last entry is excluded, the voter's last
    /// entry outside `X` (the proof is the honest one).
    Resurrect,
    /// One published flag is changed after proving.
    TamperSelection,
}

/// The freeze request `attack` sends to committee index `index` instead of `req`.
pub(crate) fn attack_freeze(
    attack: FreezeAttack,
    params: &wardens_protocol::params::ElectionParams,
    index: u8,
    mut req: wardens_protocol::freeze::FreezeRequest,
) -> wardens_protocol::freeze::FreezeRequest {
    if attack == FreezeAttack::Split {
        let drop = if index <= params.nu / 2 { params.nu } else { 1 };
        req.readys.retain(|r| r.index != drop);
        req.set = wardens_protocol::tally::ExclusionSet::from_digests(
            params.election_id,
            req.manifest.manifest_head,
            req.readys.iter().flat_map(|r| r.digests().copied()),
        );
    }
    req
}

/// The selection `attack` publishes instead of `out`.
pub(crate) fn attack_selection(
    attack: FreezeAttack,
    st: &wardens_protocol::selection::SelectionStatement<'_>,
    w: &wardens_protocol::selection::SelectionWitness<'_>,
    mut out: wardens_protocol::selection::SelectionOutput,
) -> wardens_protocol::selection::SelectionOutput {
    match attack {
        FreezeAttack::Split => out,
        FreezeAttack::Resurrect => {
            // `last` over the entries outside X only: the rule the proof forbids.
            let dummies: std::collections::HashSet<_> = st.dummies.iter().collect();
            let mut last = std::collections::BTreeMap::new();
            for (k, ((e, o), seq)) in st.entries.iter().zip(w.openings).zip(w.seqs).enumerate() {
                if e.excluded || dummies.contains(&o.voter_id) {
                    continue;
                }
                match last.get(&o.voter_id) {
                    Some((s, _)) if s > seq => {}
                    _ => {
                        last.insert(o.voter_id, (*seq, k));
                    }
                }
            }
            let mut b = vec![false; st.entries.len()];
            for (_, k) in last.into_values() {
                if let Some(x) = b.get_mut(k) {
                    *x = true;
                }
            }
            wardens_protocol::testing::forge_selection(st, w, &b)
        }
        FreezeAttack::TamperSelection => {
            if let Some(f) = out.flags.first_mut() {
                let one = wardens_crypto::Fp::ONE;
                *f = (wardens_crypto::Fp::from_u128_reduced(u128::from(*f)) + one).value();
            }
            out
        }
    }
}
