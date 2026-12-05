//! Independent election verification (D7.7) and offline certificate checking (D6.9).
//! Everything is checked against the caller's `TrustedWardens`; the hub is just a data source.
use std::collections::BTreeSet;

use wardens_protocol::ElectionId;
use wardens_protocol::VoterId;
use wardens_protocol::batch::{CustodyCertificate, LogEntryInfo, verify_cert_in_log, verify_log};
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::error::TallyError;
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{Consistency, ExclusionSet, FinalManifest, tally_partials};
use wardens_protocol::wire::{ExclusionsResponse, ResultResponse};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};

/// Everything D7.7 needs, as served by the hub.
#[derive(Clone, Debug)]
pub struct ElectionData {
    pub key_set: ElectionKeySet,
    pub census: Vec<VoterId>,
    pub log: Vec<LogEntryInfo>,
    pub manifest: FinalManifest,
    pub exclusions: ExclusionsResponse,
    pub result: ResultResponse,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOutcome {
    /// Empty when `state` is `Failed(Inconsistent)`: no tally exists.
    pub tally: Vec<u64>,
    /// Meaningful only for `Finished`.
    pub consistency: Consistency,
    pub excluded: usize,
    pub partials: usize,
    pub state: ElectionState,
}

/// D7.7, pure:
/// 1. key set (D5.5) -> genesis; 2. census against `census_root`; 3. log chain from genesis to
///    `manifest_head` and `batch_count`; 4. at least θ distinct valid frozen reports, and `X` =
///    the digests named by `exclusion_min_reports` of them (their union unless verified); 5. every partial and abstain verifies over `(manifest_head,
///    exclusion_digest)`; 6. the tally recomputed from the partials equals the published result
///    and no field exceeds `max_value` times the counted-set bound (or, for
///    `Failed(Inconsistent)`, the partials really are inconsistent and no result exists).
pub fn verify_election_data(
    data: &ElectionData,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, VerifyError> {
    let vks = data
        .key_set
        .verify(trusted, None)
        .map_err(VerifyError::KeySet)?;
    let params = &vks.params;
    let eid = &params.election_id;
    params.check_census(&data.census)?;

    if data.manifest.election_id != *eid {
        return Err(VerifyError::WrongElection);
    }
    let head = verify_log(params, trusted, &vks.genesis, &data.log)?;
    if head != data.manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: head });
    }
    if u32::try_from(data.log.len()).ok() != Some(data.manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: data.log.len(),
            expected: data.manifest.batch_count,
        });
    }
    let manifest_head = data.manifest.manifest_head;

    let mut seen = BTreeSet::new();
    for r in &data.exclusions.frozen_reports {
        r.verify(params, trusted)?;
        if r.manifest_head != manifest_head {
            return Err(VerifyError::ManifestHeadMismatch);
        }
        if !seen.insert(r.index) {
            return Err(VerifyError::DuplicateReport(r.index));
        }
    }
    // The hub freezes `X` only with at least θ reports (D7.0); fewer means it skipped the rule.
    if seen.len() < usize::from(params.theta) {
        return Err(VerifyError::TooFewReports {
            got: seen.len(),
            theta: params.theta,
        });
    }
    let set = data
        .exclusions
        .set
        .as_ref()
        .ok_or(VerifyError::MissingExclusionSet)?;
    set.check()?;
    if set.election_id != *eid || set.manifest_head != manifest_head {
        return Err(VerifyError::ManifestHeadMismatch);
    }
    let recomputed = ExclusionSet::from_reports_min(
        *eid,
        manifest_head,
        &data.exclusions.frozen_reports,
        params.exclusion_min_reports(),
    );
    if recomputed != *set {
        return Err(VerifyError::ExclusionNotUnion);
    }

    let res = &data.result;
    for p in &res.partials {
        p.verify(params, trusted)?;
        if p.manifest_head != manifest_head || p.exclusion_digest != set.exclusion_digest {
            return Err(VerifyError::InputsMismatch(p.index));
        }
    }
    for a in &res.abstains {
        a.verify(params, trusted)?;
        if a.manifest_head != manifest_head || a.exclusion_digest != set.exclusion_digest {
            return Err(VerifyError::InputsMismatch(a.index));
        }
    }

    let outcome = |tally: Vec<u64>, consistency| VerifiedOutcome {
        tally,
        consistency,
        excluded: set.excluded.len(),
        partials: res.partials.len(),
        state: res.state,
    };
    match res.state {
        ElectionState::Finished => {
            let published = res.result.as_ref().ok_or(VerifyError::MissingResult)?;
            let computed = tally_partials(params, &res.partials)?;
            if published.election_id != *eid
                || published.tally != computed.tally
                || published.consistency != computed.consistency
            {
                return Err(VerifyError::ResultMismatch);
            }
            check_tally_bound(params, &data.log, &computed.tally)?;
            Ok(outcome(computed.tally, computed.consistency))
        }
        ElectionState::Failed(FailReason::Inconsistent) => {
            if res.result.is_some() {
                return Err(VerifyError::UnexpectedResult);
            }
            match tally_partials(params, &res.partials) {
                Err(TallyError::Inconsistent) => Ok(outcome(Vec::new(), Consistency::Unchecked)),
                Err(e) => Err(e.into()),
                Ok(_) => Err(VerifyError::FailureNotProven),
            }
        }
        other => Err(VerifyError::NotVerifiable(other)),
    }
}

/// No ballot proof bounds a voter's values, so a modified client can push a field tally past
/// what honest ballots allow. Each counted ballot adds at most `max_value` per field, and the
/// counted set holds at most one package per census member and at most every logged package,
/// so `tally[f] <= max_value * min(census_size, Σ K)`. The exact `|C|` would need every batch.
fn check_tally_bound(
    params: &ElectionParams,
    log: &[LogEntryInfo],
    tally: &[u64],
) -> Result<(), VerifyError> {
    let logged: u64 = log.iter().map(|e| u64::from(e.k)).sum();
    let counted = logged.min(u64::from(params.census_size));
    let bound = u128::from(params.max_value) * u128::from(counted);
    for (field, &value) in tally.iter().enumerate() {
        if u128::from(value) > bound {
            return Err(VerifyError::TallyOutOfRange {
                field,
                value,
                bound,
            });
        }
    }
    Ok(())
}

/// Fetches everything from the hub and runs [`verify_election_data`].
pub async fn verify_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, SdkError> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    if key_set.params.election_id != *id {
        return Err(VerifyError::WrongElection.into());
    }
    let manifest = client
        .manifest(id)
        .await?
        .ok_or(SdkError::InvalidInput("election has no manifest yet"))?;
    let data = ElectionData {
        key_set,
        census: client.census(id).await?,
        log: client.log(id).await?.entries,
        manifest,
        exclusions: client.exclusions(id).await?,
        result: client.result(id).await?,
    };
    Ok(verify_election_data(&data, trusted)?)
}

/// D6.9 offline: validate `params` against `trusted` (D2), recompute `D_b` from `packages`,
/// check the quorum of distinct valid acks, and check that `log` holds an entry with the
/// certificate's position, `prev_head`, `D_b` and `K`. The params come from the caller, so they
/// are validated first: an ack carries no index in its signed body, and a committee that lists
/// one warden twice, or a quorum of 0, would let one signature (or none) pass as a quorum.
pub fn verify_certificate_offline(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    cert: &CustodyCertificate,
    packages: &[Vec<u8>],
    log: &[LogEntryInfo],
) -> Result<(), VerifyError> {
    params.validate(trusted, None)?;
    cert.verify_with_packages(params, trusted, packages)?;
    verify_cert_in_log(cert, log)?;
    Ok(())
}
