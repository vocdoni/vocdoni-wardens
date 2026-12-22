//! The light receipt check (SPEC.md "Light receipt check"): "my ballot was counted" from the
//! freeze certificate, the commitment sums its acks sign, one counted-set path and the
//! partials, without the log, the census or any batch. It trusts that fewer than r wardens are
//! dishonest; the full check ([`super::verify_ballot_counted_online`]) trusts no warden for the
//! counted set or the sums and stays the reference.
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::counted::CountedProof;
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::FreezeCertificate;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{CommitmentSums, Consistency};
use wardens_protocol::wire::ResultResponse;
use wardens_protocol::{Digest, ElectionId};

use super::check::{check_finished, check_key_set, check_records_of, election_matrix};
use super::cpu;
use crate::client::HubClient;
use crate::error::{NotCounted, ReceiptError, SdkError, VerifyError};

/// Everything a light check reads: about `nu` partials, `r` acks, `nu` commitment sums and one
/// path of about log2 |C| digests, whatever the number of ballots.
#[derive(Clone, Debug)]
pub struct LightEvidence {
    pub key_set: ElectionKeySet,
    /// The organizer's create signature over `key_set.params`.
    pub organizer_sig: Vec<u8>,
    pub certificate: FreezeCertificate,
    /// The `CommitmentSums` encoding whose digest the certificate's acks sign.
    pub sums: Vec<u8>,
    /// The receipt's membership in the certified counted set, or its absence.
    pub proof: CountedProof,
    pub result: ResultResponse,
}

/// A receipt the light check found in the certified counted set of a finished election.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightReceipt {
    /// Its position among the counted package digests, sorted.
    pub position: u64,
    /// How many packages the certified counted set holds.
    pub counted: u64,
    pub tally: Vec<u64>,
    pub consistency: Consistency,
}

/// The light check on fetched evidence: key set and organizer signature, then the receipt's
/// params, r acks over the freeze and its sums, every partial opening its warden's certified sum, the tally
/// from the partials, then the receipt's membership in the certified counted set.
pub fn verify_ballot_counted_light_data(
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    ev: &LightEvidence,
) -> Result<LightReceipt, ReceiptError> {
    let vks = check_key_set(
        &ev.key_set,
        &ev.organizer_sig,
        trusted,
        &expected.election_id,
    )?;
    pin_receipt(&vks.params, expected)?;
    check_evidence(trusted, &vks.params, receipt, ev)
}

/// The authenticated params must be the receipt's. The receipt is unsigned, so a difference is
/// [`ReceiptError::ReceiptParams`], never evidence against the hub.
fn pin_receipt(served: &ElectionParams, expected: &ElectionParams) -> Result<(), ReceiptError> {
    if served != expected {
        return Err(ReceiptError::ReceiptParams);
    }
    Ok(())
}

/// The light check past the key set, on the authenticated and pinned `params`.
fn check_evidence(
    trusted: &TrustedWardens,
    params: &ElectionParams,
    receipt: &Digest,
    ev: &LightEvidence,
) -> Result<LightReceipt, ReceiptError> {
    let id = params.election_id;
    let freeze = &ev.certificate.freeze;
    ev.certificate
        .verify(params, trusted)
        .map_err(VerifyError::Tally)?;
    let sums = CommitmentSums::decode(params, &ev.sums)
        .map_err(|_| VerifyError::Tally(TallyError::SumsMismatch))?;
    freeze.check_sums(&sums).map_err(VerifyError::Tally)?;
    let res = &ev.result;
    check_records_of(
        params,
        trusted,
        freeze.manifest_head,
        freeze.exclusion_digest,
        res,
    )?;
    if res.state != ElectionState::Finished {
        return Err(ReceiptError::NoTally(res.state));
    }
    let matrix = election_matrix(params)?;
    for p in &res.partials {
        p.check_aggregate(params, &matrix, &freeze.counted_set_digest, &sums)
            .map_err(|e| VerifyError::BadAggregate {
                index: p.index,
                reason: match e {
                    TallyError::BadAggregate { reason, .. } => reason,
                    e => e.to_string(),
                },
            })?;
    }
    let count = sums.count();
    let counted = usize::try_from(count).unwrap_or(usize::MAX);
    let outcome = check_finished(params, res, counted)?;
    let member = ev
        .proof
        .verify(&id, count, &freeze.counted_set_digest, receipt)
        .map_err(VerifyError::Tally)?;
    let (CountedProof::Member(path), true) = (&ev.proof, member) else {
        return Err(ReceiptError::NotCounted(NotCounted::NotInCountedSet));
    };
    Ok(LightReceipt {
        position: path.position,
        counted: count,
        tally: outcome.tally,
        consistency: outcome.consistency,
    })
}

/// The light check against the hub or a mirror: the key set is authenticated and its params
/// compared with `expected` before anything else is fetched. The outer error is a failed fetch,
/// the inner result the answer; a hub that serves no evidence leaves the full check.
pub async fn verify_ballot_counted_light(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
) -> Result<Result<LightReceipt, ReceiptError>, SdkError> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    let vks = match cpu(|| check_key_set(&key_set, &info.organizer_sig, trusted, id)) {
        Ok(vks) => vks,
        Err(e) => return Ok(Err(e.into())),
    };
    if let Err(e) = pin_receipt(&vks.params, expected) {
        return Ok(Err(e));
    }
    let ev = fetch_rest(client, id, receipt, key_set, info.organizer_sig).await?;
    Ok(cpu(|| check_evidence(trusted, &vks.params, receipt, &ev)))
}

/// The [`LightEvidence`] of `receipt` in election `id`, as served; nothing is trusted before
/// [`verify_ballot_counted_light_data`].
pub async fn fetch_light_evidence(
    client: &HubClient,
    id: &ElectionId,
    receipt: &Digest,
) -> Result<LightEvidence, SdkError> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    fetch_rest(client, id, receipt, key_set, info.organizer_sig).await
}

async fn fetch_rest(
    client: &HubClient,
    id: &ElectionId,
    receipt: &Digest,
    key_set: ElectionKeySet,
    organizer_sig: Vec<u8>,
) -> Result<LightEvidence, SdkError> {
    // Independent reads at once; their errors are taken in this order, so an unfrozen election
    // still reports `MissingFreezeCertificate` whichever answer comes first.
    let (freeze, sums, proof, result) = futures_util::join!(
        client.freeze(id),
        client.sums(id),
        client.counted_proof(id, receipt),
        client.result(id),
    );
    let certificate = freeze?
        .certificate
        .ok_or(VerifyError::MissingFreezeCertificate)?;
    Ok(LightEvidence {
        key_set,
        organizer_sig,
        certificate,
        sums: sums?,
        proof: proof?,
        result: result?,
    })
}
