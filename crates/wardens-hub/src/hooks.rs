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
    /// The theta-th valid partial is stored, the result not yet.
    AfterThetaValidPartial,
    /// Verified: the Ready messages are frozen (`Tallying`), the freeze is not stored yet.
    AfterFreezeReadys,
    /// The close drain ended and the queue's rows are refused; the close has not run yet.
    AfterQueueSweep,
    /// AC14: a group's bodies are in `tmp/`, nothing of the group is linked or stored.
    AfterBodyTmp,
    /// AC14: the group's bodies are linked at their addresses, its transaction not committed.
    AfterBodyRename,
    /// AC14: the group is committed; its temporary files and the unlink drain are left.
    AfterBodyCommit,
}

/// A store transaction that a test makes fail at a point, as a crash there would end it:
/// nothing of the transaction is committed. Armed per thread, for the next call that passes.
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreFault {
    /// Enqueue: the body is written, its queue row not yet.
    EnqueueAfterBody,
    /// Commit: the log rows reference the bodies, the queue rows are not deleted yet.
    CommitAfterLog,
    /// Hold: the quarantine row references the body, the queue row is not deleted yet.
    HoldAfterRow,
    /// Re-admission: the log row references the held body, the held row still does too.
    ReadmitAfterLog,
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static STORE_FAULT: std::cell::Cell<Option<StoreFault>> = const { std::cell::Cell::new(None) };
}

/// Arms `fault` for the next store call of this thread that passes it.
#[cfg(feature = "test-hooks")]
pub fn arm_store_fault(fault: Option<StoreFault>) {
    STORE_FAULT.with(|f| f.set(fault));
}

/// Fails, once, if `at` is armed on this thread.
#[cfg(feature = "test-hooks")]
pub(crate) fn store_fault(at: StoreFault) -> Result<(), crate::store::HubStoreError> {
    if STORE_FAULT.with(|f| f.get()) == Some(at) {
        STORE_FAULT.with(|f| f.set(None));
        return Err(crate::store::HubStoreError::Corrupt("injected store fault"));
    }
    Ok(())
}

#[derive(Clone, Default, Debug)]
pub struct HubHooks {
    pub crash_at: Option<HubCrashPoint>,
}

/// A dishonest hub's freeze in a verified election (test-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezeAttack {
    /// The lower half of the committee gets a freeze built without the Ready of the highest
    /// index, the upper half one without the Ready of index 1.
    Split,
    /// Every warden gets the stored `X` with a counted set that, for a voter whose last
    /// package is excluded, counts the voter's last package outside `X` instead.
    Resurrect,
}

/// A dishonest hub's answer to a warden's catch-up fetch of its own ciphertexts (test-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatchUpTamper {
    /// The last ciphertext is withheld.
    Drop,
    /// One bit of the first ciphertext is flipped.
    Flip,
}

/// The `cts` of a `Ciphertexts` reply as `tamper` edits them.
pub(crate) fn tamper_catch_up(
    tamper: CatchUpTamper,
    mut cts: Vec<(wardens_crypto::Digest, Vec<u8>)>,
) -> Vec<(wardens_crypto::Digest, Vec<u8>)> {
    match tamper {
        CatchUpTamper::Drop => {
            cts.pop();
        }
        CatchUpTamper::Flip => flip_first(cts.iter_mut().map(|(_, ct)| ct)),
    }
    cts
}

/// Flips one bit of the first of `cts` (a ciphertext that no longer hashes to its `cd_i`).
pub(crate) fn flip_first<'a>(mut cts: impl Iterator<Item = &'a mut Vec<u8>>) {
    if let Some(b) = cts.next().and_then(|ct| ct.get_mut(7)) {
        *b ^= 1;
    }
}

/// The freeze request `attack` sends to committee index `index` instead of `req`, with the
/// commitment sums and proofs root of its counted set; `logged` holds every logged package with
/// its bytes and body hash.
pub(crate) fn attack_freeze(
    attack: FreezeAttack,
    params: &wardens_protocol::params::ElectionParams,
    index: u8,
    mut req: wardens_protocol::freeze::FreezeRequest,
    logged: &[(
        wardens_protocol::tally::LoggedPackage,
        Vec<u8>,
        wardens_protocol::Digest,
    )],
) -> wardens_protocol::freeze::FreezeRequest {
    use std::collections::BTreeMap;
    use wardens_protocol::freeze::counted_set_digest;
    use wardens_protocol::tally::{CommitmentSums, ExclusionSet, LoggedPackage, counted_set};
    let eid = params.election_id;
    let log: Vec<LoggedPackage> = logged.iter().map(|(p, _, _)| *p).collect();
    let log = log.as_slice();
    let sums_of = |counted: &[LoggedPackage]| {
        let mut sums = CommitmentSums::new(params);
        for (_, bytes, _) in logged.iter().filter(|(p, _, _)| counted.contains(p)) {
            if let Ok(pkg) = crate::store::parse_logged(params, bytes) {
                let _ = sums.add(&pkg);
            }
        }
        sums.digest(&eid)
    };
    // Recomputed too, so a warden's refusal is about the counted set, not a stale root.
    let root_of = |counted: &[LoggedPackage]| {
        let pairs = (logged.iter())
            .filter(|(p, _, _)| counted.contains(p))
            .map(|(p, _, h)| (p.digest, *h));
        wardens_protocol::proofs::ProofsTree::new(pairs).root()
    };
    match attack {
        FreezeAttack::Split => {
            let drop = if index <= params.nu / 2 { params.nu } else { 1 };
            req.readys.retain(|r| r.index != drop);
            req.set = ExclusionSet::from_digests(
                eid,
                req.manifest.manifest_head,
                req.readys.iter().flat_map(|r| r.digests().copied()),
            );
            let counted = counted_set(params, log, &req.set.as_set()).unwrap_or_default();
            req.counted_set_digest = counted_set_digest(&eid, &counted);
            req.sums_digest = sums_of(&counted);
            req.proofs_root = root_of(&counted);
        }
        FreezeAttack::Resurrect => {
            let x = req.set.as_set();
            let mut last = BTreeMap::new();
            for p in log.iter().filter(|p| !x.contains(&p.digest)) {
                last.insert(p.voter_id, *p);
            }
            let mut counted: Vec<_> = last.into_values().collect();
            counted.sort_by_key(|p| (p.batch_no, p.position));
            req.counted_set_digest = counted_set_digest(&eid, &counted);
            req.sums_digest = sums_of(&counted);
            req.proofs_root = root_of(&counted);
        }
    }
    req
}
