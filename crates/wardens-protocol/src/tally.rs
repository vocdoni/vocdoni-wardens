//! Close, exclusion and tally (D7): manifest, reports, exclusion set, selection, partials,
//! interpolation and the consistency check.
use std::collections::{BTreeMap, BTreeSet};

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::lattice::{CommitmentSum, Matrix, OpeningSum, R_BYTES, decode_r};
use wardens_crypto::{Digest, Fp, WardenSigningKey, h, lagrange_coefficients};
use zeroize::Zeroizing;

use crate::encoding::Writer;
use crate::error::TallyError;
use crate::package::Package;
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId};

use crate::encoding::Reader;
use crate::error::DecodeError;
use wardens_crypto::lattice::{Commitment, LatticeError};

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

/// Body of tag `partial-aggregate`: `election_id || i || manifest_head || exclusion_digest ||
/// counted_set_digest || S[nf] || H("aggregate-randomness", R)`, `R` the encoded aggregate `R_i`.
pub fn partial_body(
    election_id: &ElectionId,
    index: u8,
    manifest_head: &Digest,
    exclusion_digest: &Digest,
    counted_set_digest: &Digest,
    sums: &[Fp],
    randomness: &[u8],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(161 + 8 * sums.len());
    w.raw(election_id)
        .u8(index)
        .raw(manifest_head)
        .raw(exclusion_digest)
        .raw(counted_set_digest);
    for s in sums {
        w.fp(*s);
    }
    w.raw(&h(ht::AGGREGATE_RANDOMNESS, &[randomness]));
    w.finish()
}

/// `PartialResult` (D7.5): warden `i`'s aggregate opening of the counted set, `S_{i,f}` as
/// canonical u64 values and `R_i` as signed i32 LE coefficients. Anyone checks it against the
/// commitment sums ([`Self::check_aggregate`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialResult {
    pub election_id: ElectionId,
    pub index: u8,
    pub manifest_head: Digest,
    pub exclusion_digest: Digest,
    pub counted_set_digest: Digest,
    pub sums: Vec<u64>,
    pub randomness: Vec<u8>,
    pub sig: Vec<u8>,
}

impl PartialResult {
    /// Signs `sum`, the warden's openings of the counted set; refuses a sum whose `R` is out of
    /// bound.
    #[allow(clippy::too_many_arguments)]
    pub fn create<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        index: u8,
        manifest_head: Digest,
        exclusion_digest: Digest,
        counted_set_digest: Digest,
        sum: &OpeningSum,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<PartialResult, TallyError> {
        let randomness = sum.encode_r().map_err(|e| TallyError::BadAggregate {
            index,
            reason: e.to_string(),
        })?;
        // The body holds the sums, not public until published: wiped after signing.
        let body = Zeroizing::new(partial_body(
            &election_id,
            index,
            &manifest_head,
            &exclusion_digest,
            &counted_set_digest,
            sum.s(),
            &randomness,
        ));
        let sig = sk
            .sign(st::PARTIAL, &body, rng)
            .map_err(TallyError::Crypto)?;
        Ok(PartialResult {
            election_id,
            index,
            manifest_head,
            exclusion_digest,
            counted_set_digest,
            sums: sum.s().iter().map(|s| s.value()).collect(),
            randomness,
            sig,
        })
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

    /// `R_i`, strictly decoded.
    pub fn randomness(&self) -> Result<Vec<i64>, TallyError> {
        decode_r(&self.randomness).map_err(|e| TallyError::BadAggregate {
            index: self.index,
            reason: format!("randomness: {e}"),
        })
    }

    /// The signature over every field, the sums' count and encoding, and `R`'s length.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        let sums = self.field_sums(params)?;
        if self.randomness.len() != R_BYTES {
            return Err(TallyError::BadAggregate {
                index: self.index,
                reason: "randomness: wrong length".into(),
            });
        }
        let body = partial_body(
            &self.election_id,
            self.index,
            &self.manifest_head,
            &self.exclusion_digest,
            &self.counted_set_digest,
            &sums,
            &self.randomness,
        );
        verify_warden_sig(params, trusted, self.index, st::PARTIAL, &body, &self.sig)
    }

    /// The aggregate opens warden `index`'s commitment sum over the checker's counted set:
    /// `counted_set_digest` and `sums` are the checker's own, and so is the count the norm bound
    /// of `R` uses. Call after [`Self::verify`].
    pub fn check_aggregate(
        &self,
        params: &ElectionParams,
        matrix: &Matrix,
        counted_set_digest: &Digest,
        sums: &CommitmentSums,
    ) -> Result<(), TallyError> {
        if self.counted_set_digest != *counted_set_digest {
            return Err(TallyError::CountedSetMismatch);
        }
        let s = self.field_sums(params)?;
        let r = self.randomness()?;
        let sum = sums
            .warden(self.index)
            .ok_or(TallyError::BadIndex(self.index))?;
        wardens_crypto::lattice::check_aggregate(matrix, &s, &r, sum, sums.count()).map_err(|e| {
            TallyError::BadAggregate {
                index: self.index,
                reason: e.to_string(),
            }
        })
    }
}

/// Per warden, the sum of the counted packages' commitments, and how many packages were added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitmentSums {
    sums: Vec<CommitmentSum>,
    count: u64,
}

impl CommitmentSums {
    pub fn new(params: &ElectionParams) -> CommitmentSums {
        CommitmentSums {
            sums: (0..params.nu)
                .map(|_| CommitmentSum::new(usize::from(params.num_fields)))
                .collect(),
            count: 0,
        }
    }

    /// Adds one counted package (parsed for this election).
    pub fn add(&mut self, pkg: &Package) -> Result<(), TallyError> {
        if pkg.commitments.len() != self.sums.len()
            || pkg
                .commitments
                .iter()
                .zip(&self.sums)
                .any(|(c, s)| c.t0.len() != s.t0.len() || c.t1.len() != s.t1.len())
        {
            return Err(TallyError::FieldCount);
        }
        for (s, c) in self.sums.iter_mut().zip(&pkg.commitments) {
            s.add(c).map_err(|_| TallyError::FieldCount)?;
        }
        self.count += 1;
        Ok(())
    }

    /// Packages added: the count of the norm bound, never a warden's claim.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Warden `index`'s commitment sum.
    pub fn warden(&self, index: u8) -> Option<&CommitmentSum> {
        self.sums.get(usize::from(index).checked_sub(1)?)
    }

    /// Sums built elsewhere (the SDK's streaming verifier): one per committee index, in order,
    /// over `count` packages.
    pub fn from_parts(sums: Vec<CommitmentSum>, count: u64) -> CommitmentSums {
        CommitmentSums { sums, count }
    }

    /// Takes out one package added before: the hub's close drops the superseded and excluded
    /// packages from the sums of the whole log (SPEC.md "Commitment sums").
    pub fn sub(&mut self, pkg: &Package) -> Result<(), TallyError> {
        if pkg.commitments.len() != self.sums.len()
            || pkg
                .commitments
                .iter()
                .zip(&self.sums)
                .any(|(c, s)| c.t0.len() != s.t0.len() || c.t1.len() != s.t1.len())
        {
            return Err(TallyError::FieldCount);
        }
        let count = self
            .count
            .checked_sub(1)
            .ok_or(TallyError::CountedSetMismatch)?;
        for (s, c) in self.sums.iter_mut().zip(&pkg.commitments) {
            s.sub(c).map_err(|_| TallyError::FieldCount)?;
        }
        self.count = count;
        Ok(())
    }

    /// `count (u64 LE) || per warden in index order: t0 || t1`, canonical u64 LE words.
    pub fn encode(&self) -> Vec<u8> {
        let lanes = self.sums.first().map_or(0, |s| s.t1.len());
        let mut w = Writer::with_capacity(8 + self.sums.len() * Commitment::byte_len(lanes));
        w.u64(self.count);
        for s in &self.sums {
            for x in s.t0.iter().chain(&s.t1) {
                w.fp(*x);
            }
        }
        w.finish()
    }

    /// Strict decode of [`Self::encode`] for `params`: exact length, canonical words.
    pub fn decode(params: &ElectionParams, bytes: &[u8]) -> Result<CommitmentSums, DecodeError> {
        let lanes = usize::from(params.num_fields);
        let mut r = Reader::new(bytes);
        let count = r.u64()?;
        let sums = (0..params.nu)
            .map(|_| {
                let c =
                    Commitment::read(r.take(Commitment::byte_len(lanes))?, lanes).map_err(|e| {
                        match e {
                            LatticeError::NonCanonical => DecodeError::NonCanonicalField,
                            _ => DecodeError::InvalidValue("commitment sums"),
                        }
                    })?;
                Ok(CommitmentSum { t0: c.t0, t1: c.t1 })
            })
            .collect::<Result<Vec<_>, DecodeError>>()?;
        r.finish()?;
        Ok(CommitmentSums { sums, count })
    }

    /// [`sums_digest`] of [`Self::encode`].
    pub fn digest(&self, election_id: &ElectionId) -> Digest {
        sums_digest(election_id, &self.encode())
    }
}

/// `H("commitment-sums", election_id || encoded)`, `encoded` a [`CommitmentSums::encode`]: what
/// a freeze ack signs, so a light check can use sums it did not build (SPEC.md "Light receipt
/// check").
pub fn sums_digest(election_id: &ElectionId, encoded: &[u8]) -> Digest {
    h(ht::COMMITMENT_SUMS, &[election_id, encoded])
}

/// One committed package in log order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoggedPackage {
    pub batch_no: u32,
    pub position: u32,
    pub voter_id: VoterId,
    pub digest: Digest,
    /// The package header's voter-signed `cast_at`.
    pub cast_at: u64,
}

impl LoggedPackage {
    /// The order of one voter's packages: the highest is its final one (SPEC.md "Ballot
    /// order"), so a held older ballot logged late loses to the voter's later one.
    pub fn rank(&self) -> (u64, u32, u32) {
        (self.cast_at, self.batch_no, self.position)
    }
}

/// D7.4 (mirrors v3 §9.2): `C = {final packages} \ X` in log order, a voter's final package being
/// its highest [`LoggedPackage::rank`]; an excluded final one restores no earlier one. Fails over
/// more than `N` distinct voter ids, excluded and superseded included (SPEC.md "Voter cap").
pub fn counted_set(
    params: &ElectionParams,
    log: &[LoggedPackage],
    excluded: &BTreeSet<Digest>,
) -> Result<Vec<LoggedPackage>, TallyError> {
    let mut finals: BTreeMap<VoterId, LoggedPackage> = BTreeMap::new();
    for p in log {
        match finals.get(&p.voter_id) {
            Some(cur) if cur.rank() > p.rank() => {}
            _ => {
                finals.insert(p.voter_id, *p);
            }
        }
    }
    let cap = params.voter_cap();
    if finals.len() > usize::try_from(cap).unwrap_or(usize::MAX) {
        return Err(TallyError::VoterCap {
            voters: finals.len(),
            cap,
        });
    }
    let mut counted: Vec<LoggedPackage> = finals
        .into_values()
        .filter(|p| !excluded.contains(&p.digest))
        .collect();
    counted.sort_by_key(|p| (p.batch_no, p.position));
    Ok(counted)
}

/// Digests of every voter's final package (the packages a Ready may list); fails as
/// [`counted_set`] over the voter cap.
pub fn final_digests(
    params: &ElectionParams,
    log: &[LoggedPackage],
) -> Result<BTreeSet<Digest>, TallyError> {
    Ok(counted_set(params, log, &BTreeSet::new())?
        .into_iter()
        .map(|p| p.digest)
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Consistency {
    /// More than theta partials, all on one polynomial.
    Consistent,
    /// Exactly theta partials: no further point to cross-check them against (each opens its
    /// commitment sum in a verified election).
    NoCrossCheck,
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
            Consistency::NoCrossCheck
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
