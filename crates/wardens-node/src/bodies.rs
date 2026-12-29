//! Ballot bodies at a warden (SPEC.md "Custody"): the check of one fetched body, and the seams
//! between the fetcher (`fetch.rs`), which reads bodies, and the sink (`record.rs`), which
//! records what passed and tells the hub.
use wardens_protocol::admission::{BatchCheckError, check_batch, check_cast_at};
use wardens_protocol::body::{max_body_len, open_body};
use wardens_protocol::package::{header_cast_at, pkg_digest};
use wardens_protocol::wire::{AdmissionError, ErrorCode};
use wardens_protocol::{Digest, ElectionId, VoterId};

use crate::Core;
use crate::custody::voter_id_of;
use crate::store::ElectionRow;

/// One package to fetch: its digest, body address and length (announced, or `u32::MAX` when an
/// offer named it without one), and its hub `seq` when announced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) pkg_digest: Digest,
    pub(crate) body_hash: Digest,
    pub(crate) len: u32,
    pub(crate) seq: Option<u64>,
}

/// A body that passed [`check_body`]: the package's public form and what the verified set keeps.
#[derive(Clone, Debug)]
pub(crate) struct Verified {
    pub(crate) item: Item,
    pub(crate) package: Vec<u8>,
    pub(crate) voter_id: VoterId,
    pub(crate) cast_at: u64,
    /// This warden's clock (unix s) at the end of the check.
    pub(crate) verified_at: u64,
}

/// Why a body was not verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failed {
    /// The body hashes right and fails eligibility, signature or proof: `BadSignature` or
    /// `BatchRejected`, from every source, with the admission reason the refusal names.
    Rejected(ErrorCode, AdmissionError),
    /// `cast_at` over `CLOCK_SKEW` ahead of this warden's clock (`InvalidState`).
    Ahead,
    /// Not fetched, or not the bytes announced: a delivery fault.
    Unavailable,
}

impl Failed {
    /// The code `EnvelopesChecked` reports.
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Failed::Rejected(code, _) => code,
            Failed::Ahead => ErrorCode::InvalidState,
            Failed::Unavailable => ErrorCode::Unavailable,
        }
    }
}

/// Length to pass for an item named without one: [`open_body`] then checks the address only.
pub(crate) const ANY_LEN: u32 = u32::MAX;

/// Checks `bytes` as the body of `item` in `row`'s election: length and address before any
/// decoding, then the package digest, census or credential, voter signature and proof (the
/// registered validator), and `cast_at` against `now`. CPU-bound: call it on the blocking pool.
pub(crate) fn check_body(
    core: &Core,
    row: &ElectionRow,
    item: &Item,
    bytes: &[u8],
    now: u64,
) -> Result<Verified, Failed> {
    let len = (item.len != ANY_LEN).then_some(item.len);
    let env = open_body(bytes, &item.body_hash, len, max_body_len(&row.params))
        .map_err(|_| Failed::Unavailable)?;
    // The address binds these bytes, not the digest the hub paired them with.
    if pkg_digest(&env.package) != item.pkg_digest {
        return Err(Failed::Unavailable);
    }
    let params = core.with_csp_key(row.params.clone());
    let census = core
        .batch_census(&params, std::slice::from_ref(&env))
        .map_err(|_| Failed::Unavailable)?;
    let envs = std::slice::from_ref(&env);
    check_batch(
        &params,
        census.as_ref(),
        Some(&*core.validator),
        envs,
        crate::OFFER_FORM,
    )
    .map_err(|e| match e {
        BatchCheckError::Refused {
            error:
                why @ (AdmissionError::BadVoterSignature
                | AdmissionError::VoterIdMismatch
                | AdmissionError::NoCredential
                | AdmissionError::BadCredential),
            ..
        } => Failed::Rejected(ErrorCode::BadSignature, why),
        BatchCheckError::TooLarge { .. } => Failed::Unavailable,
        BatchCheckError::Refused { error, .. } => Failed::Rejected(ErrorCode::BatchRejected, error),
        BatchCheckError::Proof { .. } => {
            Failed::Rejected(ErrorCode::BatchRejected, AdmissionError::InvalidProof)
        }
    })?;
    let cast_at = header_cast_at(&env.package).ok_or(Failed::Rejected(
        ErrorCode::BatchRejected,
        AdmissionError::Malformed,
    ))?;
    check_cast_at(cast_at, now).map_err(|_| Failed::Ahead)?;
    Ok(Verified {
        item: *item,
        voter_id: voter_id_of(&env.package),
        package: env.package,
        cast_at,
        verified_at: crate::now_secs(),
    })
}

/// Reads announced and offered bodies and hands each result to the sink.
pub(crate) trait BodyFetcher: Send + Sync {
    /// Items of one `EnvelopesAvailable` not in the verified set, in queue order.
    fn announce(&self, eid: ElectionId, items: Vec<Item>);
    /// Items an offer names, fetched before any announced one; they replace the election's
    /// earlier offered items.
    fn urgent(&self, eid: ElectionId, items: Vec<Item>);
    /// Drops what is queued for an election that needs no more bodies.
    fn forget(&self, eid: &ElectionId);
    /// Elections with fetcher state (test hook).
    #[cfg(feature = "test-hooks")]
    fn elections(&self) -> usize;
}

/// Records checked bodies and reports them to the hub in `EnvelopesChecked`.
pub(crate) trait BodySink: Send + Sync {
    fn verified(&self, eid: ElectionId, v: Vec<Verified>);
    fn failed(&self, eid: ElectionId, f: Vec<(Item, Failed)>);
    /// Announced items already in the verified set: reported verified, not recorded again.
    fn held(&self, eid: ElectionId, items: Vec<Item>);
    /// The `first_seq` of the hub's latest announcement, given before its items.
    fn window(&self, eid: ElectionId, first_seq: u64);
    /// A new session: the hub may have lost its marks, so every item is reported again.
    fn session(&self);
    /// Drops the state of an election that needs no more bodies.
    fn forget(&self, eid: &ElectionId);
    /// Elections with sink state (test hook).
    #[cfg(feature = "test-hooks")]
    fn elections(&self) -> usize;
}
