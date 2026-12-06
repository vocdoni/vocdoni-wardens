//! Close, exclusion and tally (D7): manifest, reports, exclusion set, selection, partials,
//! interpolation and the consistency check.
use std::collections::{BTreeMap, BTreeSet};

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::{Digest, Fp, WardenSigningKey, h, lagrange_coefficients};
use zeroize::Zeroizing;

use crate::encoding::Writer;
use crate::error::TallyError;
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};
use crate::tally_proof::proof_digest;
use crate::{ElectionId, VoterId};

/// `FinalManifest {election_id, batch_count, manifest_head = log_head}` (D7.1). Immutable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalManifest {
    pub election_id: ElectionId,
    pub batch_count: u32,
    pub manifest_head: Digest,
}

fn sorted_unique(xs: &[Digest]) -> bool {
    xs.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

/// Body of tag `exclusion-report`: `election_id || i || manifest_head || count || bad sorted`.
pub fn exclusion_report_body(
    election_id: &ElectionId,
    index: u8,
    manifest_head: &Digest,
    bad: &[Digest],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(69 + 32 * bad.len());
    w.raw(election_id)
        .u8(index)
        .raw(manifest_head)
        .len_prefix(bad.len());
    for d in bad {
        w.raw(d);
    }
    w.finish()
}

/// `ExclusionReport` (D7.2): the reporting warden's `bad_transport` pkgDigests, sorted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionReport {
    pub election_id: ElectionId,
    pub index: u8,
    pub manifest_head: Digest,
    pub bad: Vec<Digest>,
    pub sig: Vec<u8>,
}

pub(crate) fn verify_warden_sig(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    index: u8,
    tag: &str,
    body: &[u8],
    sig: &[u8],
) -> Result<(), TallyError> {
    let member = params.member(index).ok_or(TallyError::BadIndex(index))?;
    let pk = trusted.get(member).ok_or(TallyError::UntrustedSigner)?;
    pk.verify(tag, body, sig).map_err(TallyError::Signature)
}

impl ExclusionReport {
    pub fn create<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        index: u8,
        manifest_head: Digest,
        mut bad: Vec<Digest>,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<ExclusionReport, wardens_crypto::CryptoError> {
        bad.sort_unstable();
        bad.dedup();
        let body = exclusion_report_body(&election_id, index, &manifest_head, &bad);
        let sig = sk.sign(st::EXCLUSION_REPORT, &body, rng)?;
        Ok(ExclusionReport {
            election_id,
            index,
            manifest_head,
            bad,
            sig,
        })
    }

    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id || !sorted_unique(&self.bad) {
            return Err(TallyError::MismatchedInputs);
        }
        let body = exclusion_report_body(
            &self.election_id,
            self.index,
            &self.manifest_head,
            &self.bad,
        );
        verify_warden_sig(
            params,
            trusted,
            self.index,
            st::EXCLUSION_REPORT,
            &body,
            &self.sig,
        )
    }
}

/// `exclusion_digest = H("exclusion", election_id || manifest_head || count || X sorted)`.
pub fn exclusion_digest(election_id: &ElectionId, manifest_head: &Digest, x: &[Digest]) -> Digest {
    let mut w = Writer::with_capacity(68 + 32 * x.len());
    w.raw(election_id).raw(manifest_head).len_prefix(x.len());
    for d in x {
        w.raw(d);
    }
    h(ht::EXCLUSION, &[&w.finish()])
}

/// `ExclusionSet {election_id, manifest_head, X, exclusion_digest}` (D7.3). Immutable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionSet {
    pub election_id: ElectionId,
    pub manifest_head: Digest,
    pub excluded: Vec<Digest>,
    pub exclusion_digest: Digest,
}

impl ExclusionSet {
    /// `X` = union of the reports frozen by the hub (reports must already be verified).
    pub fn from_reports(
        election_id: ElectionId,
        manifest_head: Digest,
        reports: &[ExclusionReport],
    ) -> ExclusionSet {
        Self::from_reports_min(election_id, manifest_head, reports, 1)
    }

    /// `X` = digests named by at least `min_reports` distinct report indices; a repeated index
    /// counts once.
    pub fn from_reports_min(
        election_id: ElectionId,
        manifest_head: Digest,
        reports: &[ExclusionReport],
        min_reports: usize,
    ) -> ExclusionSet {
        let mut by: BTreeMap<Digest, BTreeSet<u8>> = BTreeMap::new();
        for r in reports {
            for d in &r.bad {
                by.entry(*d).or_default().insert(r.index);
            }
        }
        let excluded: Vec<Digest> = by
            .into_iter()
            .filter(|(_, who)| who.len() >= min_reports)
            .map(|(d, _)| d)
            .collect();
        ExclusionSet {
            exclusion_digest: exclusion_digest(&election_id, &manifest_head, &excluded),
            election_id,
            manifest_head,
            excluded,
        }
    }

    /// `X` = the given digests (verified mode: the union of the frozen Ready lists).
    pub fn from_digests(
        election_id: ElectionId,
        manifest_head: Digest,
        digests: impl IntoIterator<Item = Digest>,
    ) -> ExclusionSet {
        let excluded: Vec<Digest> = digests
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        ExclusionSet {
            exclusion_digest: exclusion_digest(&election_id, &manifest_head, &excluded),
            election_id,
            manifest_head,
            excluded,
        }
    }

    /// `X` sorted and unique, digest recomputes (D7.5 warden check).
    pub fn check(&self) -> Result<(), TallyError> {
        if !sorted_unique(&self.excluded)
            || exclusion_digest(&self.election_id, &self.manifest_head, &self.excluded)
                != self.exclusion_digest
        {
            return Err(TallyError::BadExclusionSet);
        }
        Ok(())
    }

    pub fn as_set(&self) -> BTreeSet<Digest> {
        self.excluded.iter().copied().collect()
    }
}

/// Body of tag `abstain`: `election_id || i || manifest_head || exclusion_digest`.
pub fn abstain_body(
    election_id: &ElectionId,
    index: u8,
    manifest_head: &Digest,
    exclusion_digest: &Digest,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(97);
    w.raw(election_id)
        .u8(index)
        .raw(manifest_head)
        .raw(exclusion_digest);
    w.finish()
}

/// `Abstain` (D7.5 sit-out rule).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Abstain {
    pub election_id: ElectionId,
    pub index: u8,
    pub manifest_head: Digest,
    pub exclusion_digest: Digest,
    pub sig: Vec<u8>,
}

impl Abstain {
    pub fn create<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        index: u8,
        manifest_head: Digest,
        exclusion_digest: Digest,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<Abstain, wardens_crypto::CryptoError> {
        let body = abstain_body(&election_id, index, &manifest_head, &exclusion_digest);
        let sig = sk.sign(st::ABSTAIN, &body, rng)?;
        Ok(Abstain {
            election_id,
            index,
            manifest_head,
            exclusion_digest,
            sig,
        })
    }

    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        let body = abstain_body(
            &self.election_id,
            self.index,
            &self.manifest_head,
            &self.exclusion_digest,
        );
        verify_warden_sig(params, trusted, self.index, st::ABSTAIN, &body, &self.sig)
    }
}

/// Body of tag `partial`: `election_id || i || manifest_head || exclusion_digest || sums[nf]`.
pub fn partial_body(
    election_id: &ElectionId,
    index: u8,
    manifest_head: &Digest,
    exclusion_digest: &Digest,
    sums: &[Fp],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(97 + 8 * sums.len());
    w.raw(election_id)
        .u8(index)
        .raw(manifest_head)
        .raw(exclusion_digest);
    for s in sums {
        w.fp(*s);
    }
    w.finish()
}

/// Body of tag `partial-proven` (verified elections): `election_id || i || manifest_head ||
/// exclusion_digest || counted_set_digest || proof_digest || sums[nf]`.
pub fn proven_partial_body(
    election_id: &ElectionId,
    index: u8,
    manifest_head: &Digest,
    exclusion_digest: &Digest,
    counted_set_digest: &Digest,
    proof_digest: &Digest,
    sums: &[Fp],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(161 + 8 * sums.len());
    w.raw(election_id)
        .u8(index)
        .raw(manifest_head)
        .raw(exclusion_digest)
        .raw(counted_set_digest)
        .raw(proof_digest);
    for s in sums {
        w.fp(*s);
    }
    w.finish()
}

/// `PartialResult` (D7.5): `S_{i,f}` as canonical u64 values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialResult {
    pub election_id: ElectionId,
    pub index: u8,
    pub manifest_head: Digest,
    pub exclusion_digest: Digest,
    pub sums: Vec<u64>,
    pub sig: Vec<u8>,
}

impl PartialResult {
    pub fn create<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        index: u8,
        manifest_head: Digest,
        exclusion_digest: Digest,
        sums: &[Fp],
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<PartialResult, wardens_crypto::CryptoError> {
        // The body holds the sums, not public until published: wiped after signing.
        let body = Zeroizing::new(partial_body(
            &election_id,
            index,
            &manifest_head,
            &exclusion_digest,
            sums,
        ));
        let sig = sk.sign(st::PARTIAL, &body, rng)?;
        Ok(PartialResult {
            election_id,
            index,
            manifest_head,
            exclusion_digest,
            sums: sums.iter().map(|s| s.value()).collect(),
            sig,
        })
    }

    /// Verified elections: the signature also covers the counted set and the tally proof's
    /// digest, under its own tag, so a plain partial never passes for a proven one.
    #[allow(clippy::too_many_arguments)]
    pub fn create_proven<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        index: u8,
        manifest_head: Digest,
        exclusion_digest: Digest,
        counted_set_digest: Digest,
        proof: &[u8],
        sums: &[Fp],
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<PartialResult, wardens_crypto::CryptoError> {
        let body = Zeroizing::new(proven_partial_body(
            &election_id,
            index,
            &manifest_head,
            &exclusion_digest,
            &counted_set_digest,
            &proof_digest(proof),
            sums,
        ));
        let sig = sk.sign(st::PARTIAL_PROVEN, &body, rng)?;
        Ok(PartialResult {
            election_id,
            index,
            manifest_head,
            exclusion_digest,
            sums: sums.iter().map(|s| s.value()).collect(),
            sig,
        })
    }

    /// Signature check of a partial made with [`Self::create_proven`].
    pub fn verify_proven(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        counted_set_digest: &Digest,
        proof: &[u8],
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        let sums = self.field_sums(params)?;
        let body = proven_partial_body(
            &self.election_id,
            self.index,
            &self.manifest_head,
            &self.exclusion_digest,
            counted_set_digest,
            &proof_digest(proof),
            &sums,
        );
        verify_warden_sig(
            params,
            trusted,
            self.index,
            st::PARTIAL_PROVEN,
            &body,
            &self.sig,
        )
    }

    /// Canonical field values; `num_fields` entries.
    pub fn field_sums(&self, params: &ElectionParams) -> Result<Vec<Fp>, TallyError> {
        if self.sums.len() != usize::from(params.num_fields) {
            return Err(TallyError::FieldCount);
        }
        self.sums
            .iter()
            .map(|&v| Fp::from_canonical(v).ok_or(TallyError::NonCanonical))
            .collect()
    }

    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        let sums = self.field_sums(params)?;
        let body = partial_body(
            &self.election_id,
            self.index,
            &self.manifest_head,
            &self.exclusion_digest,
            &sums,
        );
        verify_warden_sig(params, trusted, self.index, st::PARTIAL, &body, &self.sig)
    }
}

/// One committed package in log order. In a verified election `voter_id` holds the package's
/// handle, which is unique per submission, so the selection below counts every logged package:
/// hidden revotes replace it with the hub's selection proof (close side, not built yet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoggedPackage {
    pub batch_no: u32,
    pub position: u32,
    pub voter_id: VoterId,
    pub digest: Digest,
}

/// RH1: the first-offer position `ord_k` of each logged package, from the log slots in order
/// `(batch_no, position, bytes)`. A package re-admitted after a hold keeps the position of its
/// hold marker; any other keeps its own. Markers are not packages and get no entry.
pub fn first_offer_positions<'a>(
    slots: impl IntoIterator<Item = (u32, u32, &'a [u8])>,
) -> BTreeMap<Digest, (u32, u32)> {
    let mut marked: BTreeMap<Digest, (u32, u32)> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for (batch_no, position, bytes) in slots {
        if let Some(target) = crate::package::hold_marker_target(bytes) {
            marked.entry(target).or_insert((batch_no, position));
            continue;
        }
        let d = crate::package::pkg_digest(bytes);
        let ord = marked.remove(&d).unwrap_or((batch_no, position));
        out.entry(d).or_insert(ord);
    }
    out
}

/// D7.4 (mirrors v3 §9.2): each voter's final package is its last in log order
/// (`batch_no`, then position); a final package in `X` counts nothing and no earlier package is
/// restored. Returns `C = {final packages} \ X` in log order.
pub fn select_counted(log: &[LoggedPackage], excluded: &BTreeSet<Digest>) -> Vec<LoggedPackage> {
    let mut finals: BTreeMap<VoterId, LoggedPackage> = BTreeMap::new();
    for p in log {
        match finals.get(&p.voter_id) {
            Some(cur) if (cur.batch_no, cur.position) > (p.batch_no, p.position) => {}
            _ => {
                finals.insert(p.voter_id, *p);
            }
        }
    }
    let mut counted: Vec<LoggedPackage> = finals
        .into_values()
        .filter(|p| !excluded.contains(&p.digest))
        .collect();
    counted.sort_by_key(|p| (p.batch_no, p.position));
    counted
}

/// Digests of every logged package: a Ready may list any (hidden revotes: wardens cannot tell
/// which entries are superseded, so they complain about every one they cannot open).
pub fn listable_digests(log: &[LoggedPackage]) -> BTreeSet<Digest> {
    log.iter().map(|p| p.digest).collect()
}

/// Digests of every voter's final package.
pub fn final_digests(log: &[LoggedPackage]) -> BTreeSet<Digest> {
    select_counted(log, &BTreeSet::new())
        .into_iter()
        .map(|p| p.digest)
        .collect()
}

/// Adds one package's recovered shares into the running partial sums.
pub fn accumulate(sums: &mut [Fp], shares: &[Fp]) {
    for (s, x) in sums.iter_mut().zip(shares) {
        *s += *x;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Consistency {
    /// More than theta partials, all on one polynomial.
    Consistent,
    /// Exactly theta partials: nothing to cross-check.
    Unchecked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TallyOutcome {
    pub tally: Vec<u64>,
    pub consistency: Consistency,
}

/// D7.6: interpolate at 0 from the theta lowest indices, then evaluate that polynomial at every
/// other index and compare. `points` are `(index, sums[nf])`, any order, indices distinct.
pub fn compute_tally(
    theta: u8,
    num_fields: u8,
    points: &[(u8, Vec<Fp>)],
) -> Result<TallyOutcome, TallyError> {
    let nf = usize::from(num_fields);
    let theta_n = usize::from(theta);
    if theta == 0 || points.len() < theta_n {
        return Err(TallyError::NotEnoughPartials);
    }
    let mut sorted: Vec<&(u8, Vec<Fp>)> = points.iter().collect();
    sorted.sort_by_key(|(i, _)| *i);
    for w in sorted.windows(2) {
        if let [a, b] = w
            && a.0 == b.0
        {
            return Err(TallyError::DuplicateIndex(a.0));
        }
    }
    if sorted.iter().any(|(_, s)| s.len() != nf) {
        return Err(TallyError::FieldCount);
    }
    let (base, rest) = sorted.split_at(theta_n);
    let xs: Vec<u8> = base.iter().map(|(i, _)| *i).collect();
    let eval = |at: Fp| -> Result<Vec<Fp>, TallyError> {
        let lambdas = lagrange_coefficients(&xs, at).map_err(TallyError::Crypto)?;
        Ok((0..nf)
            .map(|f| {
                base.iter()
                    .zip(&lambdas)
                    .fold(Fp::ZERO, |acc, ((_, s), l)| {
                        acc + *l * s.get(f).copied().unwrap_or(Fp::ZERO)
                    })
            })
            .collect())
    };
    let tally = eval(Fp::ZERO)?;
    for (j, sums) in rest {
        if eval(Fp::from(*j))? != *sums {
            return Err(TallyError::Inconsistent);
        }
    }
    Ok(TallyOutcome {
        tally: tally.iter().map(|v| v.value()).collect(),
        consistency: if rest.is_empty() {
            Consistency::Unchecked
        } else {
            Consistency::Consistent
        },
    })
}

/// Hub/SDK helper: verified partials over one `(manifest_head, exclusion_digest)` -> tally.
pub fn tally_partials(
    params: &ElectionParams,
    partials: &[PartialResult],
) -> Result<TallyOutcome, TallyError> {
    let first = partials.first().ok_or(TallyError::NotEnoughPartials)?;
    if partials.iter().any(|p| {
        p.manifest_head != first.manifest_head || p.exclusion_digest != first.exclusion_digest
    }) {
        return Err(TallyError::MismatchedInputs);
    }
    let points = partials
        .iter()
        .map(|p| Ok((p.index, p.field_sums(params)?)))
        .collect::<Result<Vec<_>, TallyError>>()?;
    compute_tally(params.theta, params.num_fields, &points)
}

/// `ElectionResult {election_id, tally[nf], consistency}` (D7.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionResult {
    pub election_id: ElectionId,
    pub tally: Vec<u64>,
    pub consistency: Consistency,
}
