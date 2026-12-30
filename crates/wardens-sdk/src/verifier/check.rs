//! The verification itself, without IO: the first pass over everything but the batches, then a
//! [`Stream`] fed one batch at a time, newest first. The drivers in the parent module read the
//! batches from memory or from the hub.
use std::collections::{BTreeMap, BTreeSet};

use wardens_crypto::lattice::{CommitmentSum, Matrix};
use wardens_protocol::admission::{Eligible, check_eligibility, check_proof};
use wardens_protocol::batch::{
    LogEntryInfo, batch_digest, log_head_genesis, log_head_next, verify_log_from,
};
use wardens_protocol::body::{body_bytes, body_hash};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, key_set_digest};
use wardens_protocol::complaint::{ComplaintVerifier, ReadyEntry, check_entry, complaint_digest};
use wardens_protocol::error::{CustodyError, TallyError};
use wardens_protocol::freeze::{Freeze, FreezeCertificate, FreezeContext, FreezeRequest};
use wardens_protocol::package::{BallotEnvelope, Package, PackageForm, parse_package, pkg_digest};
use wardens_protocol::parallel;
use wardens_protocol::params::{Census, CensusEntry, ElectionParams, TrustedWardens};
use wardens_protocol::proofs::ProofsTree;
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    CommitmentSums, Consistency, ExclusionSet, FinalManifest, LoggedPackage, PartialResult,
    TallyOutcome, counted_set, tally_partials,
};
use wardens_protocol::validator::{BallotValidator, MAX_PROOF_THREADS};
use wardens_protocol::wire::{AdmissionError, ExclusionsResponse, ResultResponse};
use wardens_protocol::{Digest, ElectionId, VoterId};

use super::{CountedView, VerifiedOutcome};
use crate::error::VerifyError;

#[cfg(test)]
pub(super) mod legacy;

/// What an election is checked with besides its plain data: its freeze evidence, the complaint
/// verifier and, unless the caller skips them, the ballot proof validator.
pub(super) struct TallyCheck<'a> {
    pub request: Option<&'a FreezeRequest>,
    pub certificate: Option<&'a FreezeCertificate>,
    pub complaints: &'a dyn ComplaintVerifier,
    pub validator: Option<&'a dyn BallotValidator>,
    /// Bytes of excluded packages kept from the pass for their complaints ([`KEEP_EXCLUDED`]).
    pub keep: usize,
}

/// Excluded packages kept from the pass, in package bytes; the batches holding the rest are read
/// again. A residual of excluded packages is unbounded, so the stream's memory must not be.
#[cfg(not(target_arch = "wasm32"))]
pub(super) const KEEP_EXCLUDED: usize = 64 << 20;
#[cfg(target_arch = "wasm32")]
pub(super) const KEEP_EXCLUDED: usize = 16 << 20;

/// What the checks after the log need of one checked entry: its certificate is not kept, so a
/// streamed log costs about 72 bytes a batch.
#[derive(Clone, Copy, Debug)]
pub(super) struct LogLine {
    pub batch_no: u32,
    pub d_b: Digest,
    pub k: u32,
    pub log_head: Digest,
}

impl From<&LogEntryInfo> for LogLine {
    fn from(e: &LogEntryInfo) -> Self {
        LogLine {
            batch_no: e.batch_no,
            d_b: e.d_b,
            k: e.k,
            log_head: e.log_head,
        }
    }
}

/// Everything served but the batches, the log as checked lines.
#[derive(Clone, Copy)]
pub(super) struct Served<'a> {
    pub key_set: &'a ElectionKeySet,
    pub census: &'a [CensusEntry],
    pub log: &'a [LogLine],
    pub manifest: &'a FinalManifest,
    pub exclusions: &'a ExclusionsResponse,
    pub result: &'a ResultResponse,
}

/// The key set of election `id` against `trusted`, and its params against the organizer's create
/// signature: the id binds only the organizer key and nonce, so without the signature the hub
/// could choose the committee and θ (SPEC.md "Who is trusted for what").
pub(crate) fn check_key_set(
    key_set: &ElectionKeySet,
    organizer_sig: &[u8],
    trusted: &TrustedWardens,
    id: &ElectionId,
) -> Result<VerifiedKeySet, VerifyError> {
    let vks = key_set.verify(trusted, None).map_err(VerifyError::KeySet)?;
    if vks.params.election_id != *id {
        return Err(VerifyError::WrongElection);
    }
    vks.params
        .verify_create_sig(organizer_sig)
        .map_err(VerifyError::OrganizerSignature)?;
    Ok(vks)
}

/// The log against the manifest: positions, the head chain from the key set's genesis and every
/// custody certificate ([`check_log_part`]), then the end ([`check_log_end`]).
pub(super) fn check_log(
    vks: &VerifiedKeySet,
    trusted: &TrustedWardens,
    manifest: &FinalManifest,
    log: &[LogEntryInfo],
) -> Result<(), VerifyError> {
    if manifest.election_id != vks.params.election_id {
        return Err(VerifyError::WrongElection);
    }
    let head = check_log_part(vks, trusted, 0, &vks.genesis, log)?;
    check_log_end(manifest, &head, log.len())
}

/// `part`, the entries from position `first`, chained from the checked `head` with every
/// certificate; returns the head after them. Parallel chunks each start from the head their
/// predecessor's last entry claims, which that chunk checks: all pass exactly when `part` does.
pub(super) fn check_log_part(
    vks: &VerifiedKeySet,
    trusted: &TrustedWardens,
    first: u32,
    head: &Digest,
    part: &[LogEntryInfo],
) -> Result<Digest, VerifyError> {
    let threads = parallel::threads(MAX_PROOF_THREADS);
    let size = part.len().div_ceil(threads).max(1);
    let chunks: Vec<(usize, &[LogEntryInfo])> = part
        .chunks(size)
        .enumerate()
        .map(|(i, c)| (i * size, c))
        .collect();
    parallel::first_failure(&chunks, threads, |&(start, chunk)| {
        let from = match start.checked_sub(1) {
            None => head,
            Some(k) => &part.get(k).ok_or(CustodyError::HeadChain(first))?.log_head,
        };
        let at = u32::try_from(start)
            .ok()
            .and_then(|s| first.checked_add(s))
            .ok_or(CustodyError::LogPosition(u32::MAX))?;
        verify_log_from(&vks.params, trusted, at, from, chunk).map(|_| ())
    })
    .map_err(|(_, e)| VerifyError::Custody(e))?;
    Ok(part.last().map_or(*head, |e| e.log_head))
}

/// A checked log of `len` entries ending at `head` against the manifest's head and count.
pub(super) fn check_log_end(
    manifest: &FinalManifest,
    head: &Digest,
    len: usize,
) -> Result<(), VerifyError> {
    if *head != manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: *head });
    }
    if u32::try_from(len).ok() != Some(manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: len,
            expected: manifest.batch_count,
        });
    }
    Ok(())
}

/// The unsigned part of [`check_log`]: positions and the head chain from the key set's genesis to
/// the manifest head. What a fetch can check before it downloads any batch.
pub(super) fn check_chain(
    key_set: &ElectionKeySet,
    manifest: &FinalManifest,
    log: &[LogEntryInfo],
) -> Result<(), VerifyError> {
    let params = &key_set.params;
    if manifest.election_id != params.election_id {
        return Err(VerifyError::WrongElection);
    }
    let pd = params.digest();
    let mut head = log_head_genesis(
        &params.election_id,
        &pd,
        &key_set_digest(&pd, &key_set.keys),
    );
    for (i, e) in log.iter().enumerate() {
        let n = u32::try_from(i).map_err(|_| CustodyError::LogPosition(u32::MAX))?;
        if e.batch_no != n {
            return Err(CustodyError::LogPosition(e.batch_no).into());
        }
        if e.prev_head != head || log_head_next(&head, n, &e.d_b) != e.log_head {
            return Err(CustodyError::HeadChain(n).into());
        }
        head = e.log_head;
    }
    if head != manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: head });
    }
    if u32::try_from(log.len()).ok() != Some(manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: log.len(),
            expected: manifest.batch_count,
        });
    }
    Ok(())
}

/// `envelopes` against their log entry: `K`, and `D_b` over their package digests.
pub(super) fn check_batch(
    params: &ElectionParams,
    entry: &LogLine,
    envelopes: &[BallotEnvelope],
    threads: usize,
) -> Result<(), VerifyError> {
    if u32::try_from(envelopes.len()).ok() != Some(entry.k) {
        return Err(VerifyError::BatchDataMismatch(entry.batch_no));
    }
    // The hub serves the public form, which the log digests (SPEC.md "Ballot package").
    let digests = parallel::map(envelopes, threads, |e| pkg_digest(&e.package));
    if batch_digest(&params.election_id, &digests) != entry.d_b {
        return Err(VerifyError::BatchDataMismatch(entry.batch_no));
    }
    Ok(())
}

/// A logged package read again after the first pass: subtracted from the commitment sums
/// (added but not counted) or checked against its complaints (excluded).
#[derive(Clone, Copy, Debug)]
pub(super) struct Revisit {
    /// Its index in the log.
    pub at: usize,
    pub position: u32,
    pub digest: Digest,
    pub prove: bool,
}

/// The batches to read again, in log order, with what to do with each package.
pub(super) type Plan = Vec<(u32, Vec<Revisit>)>;

/// The second pass, batches newest first. It keeps the log as `LoggedPackage`s with each
/// package's nonce and listed body address, about 150 bytes per ballot, and per warden the sum of
/// the commitments it added; [`Stream::settle`] names the added ones outside the counted set.
pub(super) struct Stream<'a> {
    vks: &'a VerifiedKeySet,
    trusted: &'a TrustedWardens,
    served: Served<'a>,
    tally: TallyCheck<'a>,
    set: &'a ExclusionSet,
    excluded: BTreeSet<Digest>,
    census: Option<Census>,
    matrix: Matrix,
    pub threads: usize,
    next: usize,
    /// In arrival order until [`Self::settle`] reverses them into log order: the hub's `k`s size
    /// nothing before the packages are served.
    log: Vec<LoggedPackage>,
    nonces: Vec<[u8; 32]>,
    /// The body address the hub lists for each logged package, when it lists them.
    listed: Vec<Digest>,
    /// Whether each logged package's commitments are in `sums`.
    added: Vec<bool>,
    /// Per voter, the highest rank met so far.
    marks: BTreeMap<VoterId, (u64, u32, u32)>,
    /// Excluded packages kept for their complaints, by index in `log`, and their bytes.
    kept: Vec<(usize, Digest, Package)>,
    kept_bytes: usize,
    sums: RunningSums,
    counted: Vec<LoggedPackage>,
    /// `counted`'s digest, checked by `settle`.
    counted_digest: Digest,
    /// The position in `log` of each counted package.
    counted_at: Vec<usize>,
    proven: BTreeSet<Digest>,
    /// Excluded packages with no complaint served as signed.
    unserved: BTreeSet<Digest>,
}

impl<'a> Stream<'a> {
    /// The first pass past the key set and the log ([`check_key_set`], [`check_log`]): census,
    /// exclusion set, freeze evidence and every partial and abstain signature, before any batch
    /// is read.
    pub fn begin(
        vks: &'a VerifiedKeySet,
        trusted: &'a TrustedWardens,
        served: Served<'a>,
        tally: TallyCheck<'a>,
    ) -> Result<Self, VerifyError> {
        let params = &vks.params;
        let eid = &params.election_id;
        // A CSP election has no census: any census data with it is refused.
        if params.csp_key().is_none() || !served.census.is_empty() {
            params.check_census(served.census)?;
        }
        let census = params
            .csp_key()
            .is_none()
            .then(|| Census::new(served.census.iter().copied()));
        let manifest_head = served.manifest.manifest_head;
        let set = served
            .exclusions
            .set
            .as_ref()
            .ok_or(VerifyError::MissingExclusionSet)?;
        set.check()?;
        if set.election_id != *eid || set.manifest_head != manifest_head {
            return Err(VerifyError::ManifestHeadMismatch);
        }
        check_freeze_evidence(params, trusted, served.manifest, set, &tally)?;
        check_records(params, trusted, manifest_head, set, served.result)?;
        Ok(Stream {
            vks,
            trusted,
            served,
            tally,
            set,
            excluded: set.as_set(),
            census,
            matrix: election_matrix(params)?,
            threads: parallel::threads(MAX_PROOF_THREADS),
            next: 0,
            log: Vec::new(),
            nonces: Vec::new(),
            listed: Vec::new(),
            added: Vec::new(),
            marks: BTreeMap::new(),
            kept: Vec::new(),
            kept_bytes: 0,
            sums: RunningSums::new(params),
            counted: Vec::new(),
            counted_digest: [0; 32],
            counted_at: Vec::new(),
            proven: BTreeSet::new(),
            unserved: BTreeSet::new(),
        })
    }

    /// The next batch, newest first: `K`, `D_b` and every package eligible; from the last position,
    /// each is added unless excluded or outranked by one of its voter met before. Returns those
    /// added, by arrival index ([`Self::log_index`]), with the body address `listed` gives.
    pub fn batch(
        &mut self,
        envelopes: &[BallotEnvelope],
        listed: Option<&[Digest]>,
    ) -> Result<Vec<(usize, CountedBody)>, VerifyError> {
        let params: &'a ElectionParams = &self.vks.params;
        let entry = (self
            .served
            .log
            .len()
            .checked_sub(self.next.saturating_add(1)))
        .and_then(|at| self.served.log.get(at))
        .ok_or(VerifyError::BatchCountMismatch {
            got: self.next.saturating_add(1),
            expected: self.served.manifest.batch_count,
        })?;
        self.next += 1;
        let batch_no = entry.batch_no;
        if u32::try_from(envelopes.len()).ok() != Some(entry.k) {
            return Err(VerifyError::BatchDataMismatch(batch_no));
        }
        // The hub's and the wardens' admission check, on every logged package. `D_b` is checked
        // over the digests it took (a refused package's hashed apart) before any of its errors.
        let census = self.census.as_ref();
        let checked = parallel::map(envelopes, self.threads, |env| {
            check_eligibility(params, census, env, PackageForm::Public)
        });
        let digests: Vec<Digest> = (checked.iter().zip(envelopes))
            .map(|(r, env)| {
                r.as_ref()
                    .map_or_else(|_| pkg_digest(&env.package), |e| e.digest)
            })
            .collect();
        if batch_digest(&params.election_id, &digests) != entry.d_b {
            return Err(VerifyError::BatchDataMismatch(batch_no));
        }
        if let Some(listed) = listed {
            if listed.len() != envelopes.len() {
                return Err(VerifyError::BatchDataMismatch(batch_no));
            }
            self.listed.extend(listed.iter().rev());
        }
        let mut eligible = Vec::with_capacity(checked.len());
        for (pos, r) in checked.into_iter().enumerate() {
            let position =
                u32::try_from(pos).map_err(|_| VerifyError::BatchDataMismatch(batch_no))?;
            eligible.push((
                position,
                r.map_err(|e| match e {
                    AdmissionError::Malformed | AdmissionError::WrongElection => {
                        VerifyError::MalformedPackage { batch_no, position }
                    }
                    error => VerifyError::Ineligible {
                        batch_no,
                        position,
                        error,
                    },
                })?,
            ));
        }
        let mut added = Vec::new();
        for (position, e) in eligible.into_iter().rev() {
            let Eligible {
                package: pkg,
                digest,
                ..
            } = e;
            let p = LoggedPackage {
                batch_no,
                position,
                voter_id: pkg.voter_id,
                digest,
                cast_at: pkg.cast_at,
            };
            // An honest log orders each voter's packages by rank, so the first met is its final one;
            // a higher one met later (a log out of order) is added too, the other subtracted at
            // `settle`. An excluded one marks its voter: it restores no earlier package.
            let newer = (self.marks.get(&p.voter_id)).is_none_or(|m| p.rank() > *m);
            if newer {
                self.marks.insert(p.voter_id, p.rank());
            }
            let excluded = self.excluded.contains(&digest);
            let add = newer && !excluded;
            if add {
                self.sums.apply(&pkg, true)?;
                let listed = listed.and_then(|l| l.get(usize::try_from(position).ok()?));
                let body = CountedBody {
                    batch_no,
                    position,
                    digest,
                    listed: listed.copied(),
                };
                added.push((self.log.len(), body));
            }
            self.added.push(add);
            self.log.push(p);
            self.nonces.push(pkg.nonce);
            let len = (usize::try_from(position).ok())
                .and_then(|i| envelopes.get(i))
                .map_or(usize::MAX, |e| e.package.len());
            if excluded && len <= self.tally.keep.saturating_sub(self.kept_bytes) {
                self.kept_bytes += len;
                self.kept.push((self.log.len() - 1, digest, pkg));
            }
        }
        Ok(added)
    }

    /// After [`Self::settle`]: the index in the log of the package that arrived `arrival`-th.
    pub fn log_index(&self, arrival: usize) -> Option<usize> {
        self.log.len().checked_sub(arrival.checked_add(1)?)
    }

    /// After [`Self::settle`]: the index in the log of each counted package, in log order.
    pub fn counted_at(&self) -> &[usize] {
        &self.counted_at
    }

    /// After the last batch: no repeated package, the counted set (within the voter cap), the
    /// Ready lists and the freeze against it. Returns the batches to read again: those holding a
    /// package added but not counted, or an excluded one.
    pub fn settle(&mut self) -> Result<Plan, VerifyError> {
        let params = &self.vks.params;
        let eid = params.election_id;
        if self.next != self.served.log.len() {
            return Err(VerifyError::BatchCountMismatch {
                got: self.next,
                expected: self.served.manifest.batch_count,
            });
        }
        self.log.reverse();
        self.nonces.reverse();
        self.listed.reverse();
        self.added.reverse();
        self.marks = BTreeMap::new();
        let last = self.log.len().saturating_sub(1);
        self.kept.reverse();
        for (at, _, _) in &mut self.kept {
            *at = last - *at;
        }
        // A package digest or `(voter_id, nonce)` appears once in the whole log; a replayed
        // earlier package would otherwise become its voter's last (SPEC.md "Admission rules").
        if let Some(p) = first_repeat(&self.log, &self.nonces) {
            return Err(VerifyError::RepeatedPackage {
                batch_no: p.batch_no,
                position: p.position,
            });
        }
        self.nonces = Vec::new();
        let (Some(req), Some(cert)) = (self.tally.request, self.tally.certificate) else {
            // Over the voter cap the election is invalid: that refutes before a missing freeze.
            counted_set(params, &self.log, &self.excluded)?;
            return Err(match self.tally.request {
                None => VerifyError::MissingFreezeRequest,
                Some(_) => VerifyError::MissingFreezeCertificate,
            });
        };
        let cx = FreezeContext {
            params,
            trusted: self.trusted,
            log: &self.log,
        };
        // The counted set and its digest as `check_lists` built and checked them.
        let (mut requested, counted) = req.check_lists_counted(&cx)?;
        requested.proofs_root = requested_freeze(req, cert).proofs_root;
        // The sums are complete only after the batches read again: `finish` checks them.
        let want = Freeze {
            election_id: eid,
            batch_count: self.served.manifest.batch_count,
            manifest_head: self.served.manifest.manifest_head,
            exclusion_digest: self.set.exclusion_digest,
            counted_set_digest: requested.counted_set_digest,
            sums_digest: cert.freeze.sums_digest,
            proofs_root: requested.proofs_root,
        };
        if cert.freeze != want || requested != want {
            return Err(VerifyError::FreezeMismatch);
        }
        // `counted` follows the log's order, so one walk finds the packages outside it. A counted
        // package outranks every other of its voter, so it was added: corrections only subtract.
        let mut plan: Plan = Vec::new();
        let mut counted_at = Vec::with_capacity(counted.len());
        let mut rest = counted.iter().peekable();
        let mut kept = self.kept.iter().map(|(at, _, _)| *at).peekable();
        for (at, p) in self.log.iter().enumerate() {
            let added = self.added.get(at).copied().unwrap_or(false);
            if rest
                .peek()
                .is_some_and(|c| (c.batch_no, c.position) == (p.batch_no, p.position))
            {
                if !added {
                    return Err(uncovered());
                }
                rest.next();
                counted_at.push(at);
                continue;
            }
            let prove = self.excluded.contains(&p.digest);
            if (!prove && !added) || kept.next_if_eq(&at).is_some() {
                continue;
            }
            let r = Revisit {
                at,
                position: p.position,
                digest: p.digest,
                prove,
            };
            match plan.last_mut() {
                Some((n, v)) if *n == p.batch_no => v.push(r),
                _ => plan.push((p.batch_no, vec![r])),
            }
        }
        self.counted = counted;
        self.counted_digest = requested.counted_set_digest;
        self.counted_at = counted_at;
        Ok(plan)
    }

    /// After [`Self::settle`]: the excluded packages kept from the pass, in log order, for their
    /// complaints; the plan holds the others.
    pub fn take_kept(&mut self) -> Vec<(Digest, Package)> {
        self.kept_bytes = 0;
        std::mem::take(&mut self.kept)
            .into_iter()
            .map(|(_, d, p)| (d, p))
            .collect()
    }

    /// Test hook: flips whether the package at log index `at` is in the sums, as a bookkeeping
    /// bug would, without touching the sums or their count.
    #[cfg(test)]
    pub fn flip_added(&mut self, at: usize) {
        if let Some(a) = self.added.get_mut(at) {
            *a = !*a;
        }
    }

    /// After [`Self::settle`]: each counted package, in log order, with the body address the
    /// hub lists for it.
    pub fn counted_bodies(&self) -> Vec<CountedBody> {
        (self.counted.iter().zip(&self.counted_at))
            .map(|(c, &at)| CountedBody {
                batch_no: c.batch_no,
                position: c.position,
                digest: c.digest,
                listed: self.listed.get(at).copied(),
            })
            .collect()
    }

    pub fn validator(&self) -> Option<&'a dyn BallotValidator> {
        self.tally.validator
    }

    /// The root the freeze certificate binds; `None` for a freeze from before protocol 14 (SPEC.md
    /// "Verification").
    pub fn proofs_root(&self) -> Option<Digest> {
        self.tally.certificate.and_then(|c| c.freeze.proofs_root)
    }

    /// A counted package's body, opened (`body::open_body`): the package `b` names, signed by
    /// an eligible voter, with a proof `v` accepts for the voter's weight.
    pub fn check_body(
        &self,
        v: &dyn BallotValidator,
        b: &CountedBody,
        env: &BallotEnvelope,
    ) -> Result<(), VerifyError> {
        let params = &self.vks.params;
        let bad = |reason: String| VerifyError::BadBody {
            digest: b.digest,
            reason,
        };
        let e = check_eligibility(params, self.census.as_ref(), env, PackageForm::Public)
            .map_err(|e| bad(format!("envelope: {e:?}")))?;
        if e.digest != b.digest {
            return Err(bad("another package".into()));
        }
        check_proof(params, v, &e, env.validity_proof.as_deref()).map_err(|e| {
            VerifyError::BallotProof {
                batch_no: b.batch_no,
                reason: format!("package {}: {e}", b.position),
            }
        })
    }

    /// Batch `batch_no` of the plan read again: its `D_b` gives the packages of the first pass,
    /// added ones outside the counted set are subtracted. Returns the excluded ones, parsed, for
    /// their complaints.
    pub fn revisit(
        &mut self,
        batch_no: u32,
        needs: &[Revisit],
        envelopes: &[BallotEnvelope],
    ) -> Result<Vec<(Digest, Package)>, VerifyError> {
        let params = &self.vks.params;
        let entry = usize::try_from(batch_no)
            .ok()
            .and_then(|i| self.served.log.get(i))
            .ok_or(VerifyError::BatchDataMismatch(batch_no))?;
        check_batch(params, entry, envelopes, self.threads)?;
        let mut prove = Vec::new();
        for r in needs {
            let position = r.position;
            let pkg = usize::try_from(position)
                .ok()
                .and_then(|i| envelopes.get(i))
                .and_then(|e| parse_package(params, &e.package).ok())
                .ok_or(VerifyError::MalformedPackage { batch_no, position })?;
            if r.prove {
                prove.push((r.digest, pkg));
            } else {
                self.sums.apply(&pkg, false)?;
                if let Some(a) = self.added.get_mut(r.at) {
                    *a = false;
                }
            }
        }
        Ok(prove)
    }

    /// The Ready listings of excluded package `d`, in Ready order.
    pub fn listings(&self, d: &Digest) -> Vec<(u8, ReadyEntry)> {
        self.tally
            .request
            .map(|req| {
                req.readys
                    .iter()
                    .filter_map(|r| r.entry(d).map(|e| (r.index, *e)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The checker of the election's complaints.
    pub fn complaints(&self) -> Complaints<'_> {
        Complaints {
            params: &self.vks.params,
            matrix: &self.matrix,
            key_set: self.served.key_set,
            verifier: self.tally.complaints,
        }
    }

    /// Excluded package `d` has one valid complaint.
    pub fn proven(&mut self, d: Digest) {
        self.proven.insert(d);
    }

    /// Excluded package `d` has no complaint served as signed: [`Self::finish`] reports it
    /// `ComplaintMissing` once every other check passed.
    pub fn unserved(&mut self, d: Digest) {
        self.unserved.insert(d);
    }

    /// Every excluded package proven, every partial's aggregate against the sums of the counted
    /// set, the published result and its range.
    pub fn finish(self) -> Result<(VerifiedOutcome, CountedView), VerifyError> {
        let params = &self.vks.params;
        let settled = |d: &&Digest| self.proven.contains(*d) || self.unserved.contains(*d);
        if let Some(d) = self.excluded.iter().find(|d| !settled(d)) {
            return Err(unproven(*d).into());
        }
        // The packages in the sums are the counted ones, by log index, not by count. No served log
        // reaches a difference (settle fails a counted package not added); it guards the bookkeeping.
        let mut want = self.counted_at.iter().peekable();
        let same = self.added.len() == self.log.len()
            && (self.added.iter().enumerate()).all(|(at, &a)| a == want.next_if_eq(&&at).is_some())
            && want.peek().is_none();
        let count = u64::try_from(self.counted.len()).unwrap_or(u64::MAX);
        if !same || self.sums.count != count {
            return Err(uncovered());
        }
        // The certified sums are the ones a light check uses: r wardens signed them.
        if let Some(cert) = self.tally.certificate {
            cert.freeze.check_sums(&self.sums.to_commitment_sums())?;
        }
        let csd = self.counted_digest;
        let res = self.served.result;
        for p in &res.partials {
            check_aggregate(params, &self.matrix, &csd, &self.sums, p).map_err(|e| {
                VerifyError::BadAggregate {
                    index: p.index,
                    reason: match e {
                        TallyError::BadAggregate { reason, .. } => reason,
                        e => e.to_string(),
                    },
                }
            })?;
        }
        let outcome = |tally: Vec<u64>, consistency| VerifiedOutcome {
            tally,
            consistency,
            excluded: self.set.excluded.len(),
            partials: res.partials.len(),
            state: res.state,
            bodies_bound_by_freeze: self.proofs_root().is_some(),
        };
        let out = match res.state {
            ElectionState::Finished => {
                let computed = check_finished(params, res, self.counted.len())?;
                outcome(computed.tally, computed.consistency)
            }
            ElectionState::Failed(FailReason::Inconsistent) => {
                if res.result.is_some() {
                    return Err(VerifyError::UnexpectedResult);
                }
                match tally_partials(params, &res.partials) {
                    Err(TallyError::Inconsistent) => outcome(Vec::new(), Consistency::NoCrossCheck),
                    Err(e) => return Err(e.into()),
                    Ok(_) => return Err(VerifyError::FailureNotProven),
                }
            }
            other => return Err(VerifyError::NotVerifiable(other)),
        };
        // No verdict on an exclusion whose complaint is not served, after every refutation.
        if let Some(d) = self.excluded.iter().find(|d| !self.proven.contains(*d)) {
            return Err(VerifyError::ComplaintMissing { digest: *d });
        }
        let view = CountedView {
            log: self.log,
            excluded: self.excluded,
            counted_digest: csd,
            counted: count,
        };
        Ok((out, view))
    }
}

/// Checks one complaint against the logged package and the key set.
pub(super) struct Complaints<'a> {
    params: &'a ElectionParams,
    matrix: &'a Matrix,
    key_set: &'a ElectionKeySet,
    verifier: &'a dyn ComplaintVerifier,
}

impl Complaints<'_> {
    /// [`Self::check`] of a served blob; `None` if it is not the one the Ready signed, which is
    /// bad serving and evidence against no signer.
    pub fn check_served(
        &self,
        index: u8,
        entry: &ReadyEntry,
        pkg: &Package,
        proof: &[u8],
    ) -> Option<Result<(), TallyError>> {
        (complaint_digest(proof) == entry.proof_digest)
            .then(|| self.check(index, entry, pkg, proof))
    }

    pub fn check(
        &self,
        index: u8,
        entry: &ReadyEntry,
        pkg: &Package,
        proof: &[u8],
    ) -> Result<(), TallyError> {
        let ek = usize::from(index)
            .checked_sub(1)
            .and_then(|k| self.key_set.keys.get(k))
            .map(|k| k.ek.as_slice())
            .ok_or(TallyError::BadIndex(index))?;
        check_entry(
            self.params,
            self.matrix,
            index,
            entry,
            ek,
            pkg,
            proof,
            Some(self.verifier),
        )
    }
}

/// The commitment sums are not those of the counted set: no served log reaches it.
fn uncovered() -> VerifyError {
    VerifyError::BadAggregate {
        index: 0,
        reason: "commitment sums do not cover the counted set".into(),
    }
}

/// An excluded package that no listing proved.
pub(super) fn unproven(d: Digest) -> TallyError {
    TallyError::BadComplaint {
        index: 0,
        digest: d,
        reason: "no valid complaint for an excluded package".into(),
    }
}

/// A counted package, where the log holds it, and the body address the hub lists for it
/// (`None` offline, where the proofs come with the envelopes).
#[derive(Clone, Copy, Debug)]
pub(super) struct CountedBody {
    pub batch_no: u32,
    pub position: u32,
    pub digest: Digest,
    pub listed: Option<Digest>,
}

/// The address of `env`'s body, its proof included.
pub(super) fn held_body_hash(env: &BallotEnvelope) -> Option<Digest> {
    body_bytes(env).ok().map(|b| body_hash(&b))
}

/// `proofs_root` over `(package digest, body address)` of the counted set.
pub(super) fn proofs_root_of(pairs: impl IntoIterator<Item = (Digest, Digest)>) -> Digest {
    ProofsTree::new(pairs).root()
}

/// The freeze `req` asks for: a certificate from before protocol 14 has no proofs root, and then
/// the request's is not read (`fetch_freeze` builds it from a summary without one).
pub(super) fn requested_freeze(req: &FreezeRequest, cert: &FreezeCertificate) -> Freeze {
    Freeze {
        proofs_root: cert.freeze.proofs_root.and(Some(req.proofs_root)),
        ..req.freeze()
    }
}

/// The freeze request and certificate against the manifest and exclusion set;
/// the certificate's signatures here, its counted-set digest once the batches give the set.
fn check_freeze_evidence(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest: &FinalManifest,
    set: &ExclusionSet,
    t: &TallyCheck<'_>,
) -> Result<(), VerifyError> {
    let req = t.request.ok_or(VerifyError::MissingFreezeRequest)?;
    if req.manifest != *manifest || req.set != *set {
        return Err(VerifyError::FreezeMismatch);
    }
    let cert = t.certificate.ok_or(VerifyError::MissingFreezeCertificate)?;
    cert.verify(params, trusted)?;
    if cert.freeze != requested_freeze(req, cert) {
        return Err(VerifyError::FreezeMismatch);
    }
    Ok(())
}

/// A finished election's published result: the tally its partials (aggregates checked already)
/// give, within its range; a certified empty counted set needs no partial, its tally is zero.
pub(super) fn check_finished(
    params: &ElectionParams,
    res: &ResultResponse,
    counted: usize,
) -> Result<TallyOutcome, VerifyError> {
    let published = res.result.as_ref().ok_or(VerifyError::MissingResult)?;
    let computed = if counted == 0 && res.partials.is_empty() {
        TallyOutcome {
            tally: vec![0; usize::from(params.num_fields)],
            consistency: Consistency::Consistent,
        }
    } else {
        tally_partials(params, &res.partials)?
    };
    if published.election_id != params.election_id
        || published.tally != computed.tally
        || published.consistency != computed.consistency
    {
        return Err(VerifyError::ResultMismatch);
    }
    check_tally_bound(params, counted, &computed.tally)?;
    Ok(computed)
}

/// Every partial and abstain: one per index, in every election, as a warden publishes once
/// (SPEC.md "What the hub can and cannot do"); signed and bound to the manifest and exclusion set.
fn check_records(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest_head: Digest,
    set: &ExclusionSet,
    res: &ResultResponse,
) -> Result<(), VerifyError> {
    check_records_of(params, trusted, manifest_head, set.exclusion_digest, res)
}

/// [`check_records`] against the manifest head and exclusion digest alone.
pub(super) fn check_records_of(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest_head: Digest,
    exclusion_digest: Digest,
    res: &ResultResponse,
) -> Result<(), VerifyError> {
    let mut seen = BTreeSet::new();
    for i in res
        .partials
        .iter()
        .map(|p| p.index)
        .chain(res.abstains.iter().map(|a| a.index))
    {
        if !seen.insert(i) {
            return Err(VerifyError::DuplicateRecord(i));
        }
    }
    for p in &res.partials {
        p.verify(params, trusted)?;
        if p.manifest_head != manifest_head || p.exclusion_digest != exclusion_digest {
            return Err(VerifyError::InputsMismatch(p.index));
        }
    }
    for a in &res.abstains {
        a.verify(params, trusted)?;
        if a.manifest_head != manifest_head || a.exclusion_digest != exclusion_digest {
            return Err(VerifyError::InputsMismatch(a.index));
        }
    }
    Ok(())
}

/// The first logged package, in log order, whose digest or `(voter_id, nonce)` an earlier one
/// has. Sorting positions by key keeps the check at a few bytes per ballot.
fn first_repeat<'l>(log: &'l [LoggedPackage], nonces: &[[u8; 32]]) -> Option<&'l LoggedPackage> {
    let mut order: Vec<usize> = (0..log.len()).collect();
    let mut first: Option<usize> = None;
    let mut scan = |order: &[usize], same: &dyn Fn(usize, usize) -> bool| {
        for w in order.windows(2) {
            if let [a, b] = *w
                && same(a, b)
            {
                first = Some(first.map_or(b, |f| f.min(b)));
            }
        }
    };
    let digest = |i: usize| log.get(i).map(|p| p.digest);
    order.sort_unstable_by_key(|&i| (digest(i), i));
    scan(&order, &|a, b| digest(a) == digest(b));
    let key = |i: usize| (log.get(i).map(|p| p.voter_id), nonces.get(i));
    order.sort_unstable_by_key(|&i| (key(i), i));
    scan(&order, &|a, b| key(a) == key(b));
    first.and_then(|i| log.get(i))
}

/// Per warden, the sum of the commitments of the packages added minus those subtracted, and
/// their count. Sums are mod p, so a subtraction is exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RunningSums {
    sums: Vec<CommitmentSum>,
    count: u64,
}

impl RunningSums {
    pub fn new(params: &ElectionParams) -> RunningSums {
        RunningSums {
            sums: (0..params.nu)
                .map(|_| CommitmentSum::new(usize::from(params.num_fields)))
                .collect(),
            count: 0,
        }
    }

    /// Adds (`add`) or subtracts one package parsed for this election.
    pub fn apply(&mut self, pkg: &Package, add: bool) -> Result<(), TallyError> {
        if pkg.commitments.len() != self.sums.len()
            || pkg
                .commitments
                .iter()
                .zip(&self.sums)
                .any(|(c, s)| c.t0.len() != s.t0.len() || c.t1.len() != s.t1.len())
        {
            return Err(TallyError::FieldCount);
        }
        self.count = if add {
            self.count.checked_add(1)
        } else {
            self.count.checked_sub(1)
        }
        .ok_or(TallyError::FieldCount)?;
        for (s, c) in self.sums.iter_mut().zip(&pkg.commitments) {
            for (a, b) in s.t0.iter_mut().zip(&c.t0).chain(s.t1.iter_mut().zip(&c.t1)) {
                if add {
                    *a += *b;
                } else {
                    *a -= *b;
                }
            }
        }
        Ok(())
    }

    pub fn warden(&self, index: u8) -> Option<&CommitmentSum> {
        self.sums.get(usize::from(index).checked_sub(1)?)
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn to_commitment_sums(&self) -> CommitmentSums {
        CommitmentSums::from_parts(self.sums.clone(), self.count)
    }
}

/// `PartialResult::check_aggregate` over [`RunningSums`]: the partial (signature already
/// verified) opens its warden's sum, with the checker's own counted-set digest and count.
fn check_aggregate(
    params: &ElectionParams,
    matrix: &Matrix,
    counted_set_digest: &Digest,
    sums: &RunningSums,
    p: &PartialResult,
) -> Result<(), TallyError> {
    if p.counted_set_digest != *counted_set_digest {
        return Err(TallyError::CountedSetMismatch);
    }
    let s = p.field_sums(params)?;
    let r = p.randomness()?;
    let sum = sums.warden(p.index).ok_or(TallyError::BadIndex(p.index))?;
    wardens_crypto::lattice::check_aggregate(matrix, &s, &r, sum, sums.count()).map_err(|e| {
        TallyError::BadAggregate {
            index: p.index,
            reason: e.to_string(),
        }
    })
}

/// The election's public matrix. Expansion fails only if 256 counters all give a singular block,
/// which no election meets in practice; it is reported against no warden (index 0).
pub(super) fn election_matrix(params: &ElectionParams) -> Result<Matrix, VerifyError> {
    Matrix::for_election(&params.election_id).map_err(|e| VerifyError::BadAggregate {
        index: 0,
        reason: format!("election matrix: {e}"),
    })
}

/// Each of the `counted` ballots adds at most the lane maximum `max_value` per field, so
/// `tally[f] <= max_value * |C|`; a tally past it means a proof or an opening was unsound.
fn check_tally_bound(
    params: &ElectionParams,
    counted: usize,
    tally: &[u64],
) -> Result<(), VerifyError> {
    let counted = u64::try_from(counted).unwrap_or(u64::MAX);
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

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_crypto::Fp;
    use wardens_crypto::lattice::Commitment;
    use wardens_protocol::params::{Eligibility, PARAMS_VERSION};

    fn params() -> ElectionParams {
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: [1; 32],
            organizer_nonce: [2; 32],
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields: 4,
            max_value: 10,
            start: 0,
            end: 1,
            flags: wardens_protocol::params::FLAG_VERIFIED,
            organizer_pk: Vec::new(),
            eligibility: Eligibility::Census {
                root: [0; 32],
                size: 1,
            },
            ballot_rules: [0; 32],
            committee: Vec::new(),
        }
    }

    /// A package with pseudo-random commitments (its ciphertexts play no part in the sums).
    fn package(params: &ElectionParams, seed: u64) -> Package {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            Fp::from_canonical(x >> 1).unwrap()
        };
        let shape = CommitmentSum::new(usize::from(params.num_fields));
        Package {
            election_id: params.election_id,
            voter_id: [0; 32],
            nonce: [0; 32],
            weight: 1,
            cast_at: 0,
            cds: Vec::new(),
            commitments: (0..params.nu)
                .map(|_| Commitment {
                    t0: shape.t0.iter().map(|_| next()).collect(),
                    t1: shape.t1.iter().map(|_| next()).collect(),
                })
                .collect(),
        }
    }

    /// Adding every package and subtracting the superseded and excluded ones gives the sums
    /// and count `CommitmentSums` builds over the counted ones alone.
    #[test]
    fn running_sums_equal_the_sums_of_the_counted_set() {
        let params = params();
        let pkgs: Vec<Package> = (1..=8).map(|i| package(&params, i)).collect();
        let dropped = [1usize, 4, 5];
        let mut running = RunningSums::new(&params);
        let mut direct = CommitmentSums::new(&params);
        for (i, p) in pkgs.iter().enumerate() {
            running.apply(p, true).unwrap();
            if !dropped.contains(&i) {
                direct.add(p).unwrap();
            }
        }
        for &i in &dropped {
            running.apply(&pkgs[i], false).unwrap();
        }
        assert_eq!(running.count(), direct.count());
        for index in 1..=params.nu {
            assert_eq!(running.warden(index), direct.warden(index));
        }
        assert_eq!(running.to_commitment_sums(), direct);
        assert_ne!(running.warden(1), RunningSums::new(&params).warden(1));
        assert!(RunningSums::new(&params).apply(&pkgs[0], false).is_err());
    }

    #[test]
    fn the_first_repeat_is_the_earliest_later_copy() {
        let lp = |position: u32, voter: u8, digest: u8| LoggedPackage {
            batch_no: 0,
            position,
            voter_id: [voter; 32],
            digest: [digest; 32],
            cast_at: 0,
        };
        let log = [
            lp(0, 1, 1),
            lp(1, 2, 2),
            lp(2, 1, 3),
            lp(3, 3, 2),
            lp(4, 1, 5),
        ];
        let nonces = [[1; 32], [1; 32], [2; 32], [3; 32], [1; 32]];
        // Position 3 repeats position 1's digest, position 4 position 0's (voter, nonce).
        assert_eq!(first_repeat(&log, &nonces).map(|p| p.position), Some(3));
        assert_eq!(
            first_repeat(&log[..4], &nonces[..4]).map(|p| p.position),
            Some(3)
        );
        assert_eq!(first_repeat(&log[..3], &nonces[..3]), None);
        let mut nonces = nonces;
        nonces[2] = [1; 32];
        assert_eq!(first_repeat(&log, &nonces).map(|p| p.position), Some(2));
    }
}
