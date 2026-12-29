//! The two-pass stream before SDK-1, kept for one release as the oracle of the differential test
//! (`super::super::differential`): batches in log order, every package outside the exclusion set
//! added, then each batch holding a superseded or excluded package read again.
use std::collections::BTreeMap;

use super::*;
use crate::verifier::{ElectionData, TallyEvidence, served};

/// A logged package read again after the first pass: subtracted from the commitment sums
/// (superseded) or checked against its complaints (excluded).
#[derive(Clone, Copy, Debug)]
pub struct Revisit {
    pub position: u32,
    pub digest: Digest,
    pub prove: bool,
}

/// The batches to read again, in log order, with what to do with each package.
pub type Plan = Vec<(u32, Vec<Revisit>)>;

/// The second pass. It keeps the log as `LoggedPackage`s with each package's nonce and listed
/// body address, about 150 bytes per ballot, and per warden the sum of the commitments of every
/// package outside the exclusion set; [`Stream::settle`] names the superseded ones to subtract.
pub struct Stream<'a> {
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
    log: Vec<LoggedPackage>,
    nonces: Vec<[u8; 32]>,
    /// The body address the hub lists for each logged package, when it lists them.
    listed: Vec<Digest>,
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
            sums: RunningSums::new(params),
            counted: Vec::new(),
            counted_digest: [0; 32],
            counted_at: Vec::new(),
            proven: BTreeSet::new(),
            unserved: BTreeSet::new(),
        })
    }

    /// The next logged batch: `K` and `D_b`, every package eligible, its commitments added unless
    /// it is excluded. `listed` is the body address the hub lists for each envelope; the proofs
    /// are checked once the counted set is known ([`Self::check_body`]).
    pub fn batch(
        &mut self,
        envelopes: &[BallotEnvelope],
        listed: Option<&[Digest]>,
    ) -> Result<(), VerifyError> {
        let params: &'a ElectionParams = &self.vks.params;
        let entry = self
            .served
            .log
            .get(self.next)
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
            self.listed.extend_from_slice(listed);
        }
        for (pos, r) in checked.into_iter().enumerate() {
            let position =
                u32::try_from(pos).map_err(|_| VerifyError::BatchDataMismatch(batch_no))?;
            let Eligible {
                package: pkg,
                digest,
                ..
            } = r.map_err(|e| match e {
                AdmissionError::Malformed | AdmissionError::WrongElection => {
                    VerifyError::MalformedPackage { batch_no, position }
                }
                error => VerifyError::Ineligible {
                    batch_no,
                    position,
                    error,
                },
            })?;
            if !self.excluded.contains(&digest) {
                self.sums.apply(&pkg, true)?;
            }
            self.log.push(LoggedPackage {
                batch_no,
                position,
                voter_id: pkg.voter_id,
                digest,
                cast_at: pkg.cast_at,
            });
            self.nonces.push(pkg.nonce);
        }
        Ok(())
    }

    /// After the last batch: no repeated package, the counted set (within the voter cap), the
    /// Ready lists and the freeze against it. Returns the batches to read again.
    pub fn settle(&mut self) -> Result<Plan, VerifyError> {
        let params = &self.vks.params;
        let eid = params.election_id;
        if self.next != self.served.log.len() {
            return Err(VerifyError::BatchCountMismatch {
                got: self.next,
                expected: self.served.manifest.batch_count,
            });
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
        // `counted` follows the log's order, so one walk finds the packages outside it.
        let mut plan: Plan = Vec::new();
        let mut counted_at = Vec::with_capacity(counted.len());
        let mut rest = counted.iter().peekable();
        for (at, p) in self.log.iter().enumerate() {
            if rest
                .peek()
                .is_some_and(|c| (c.batch_no, c.position) == (p.batch_no, p.position))
            {
                rest.next();
                counted_at.push(at);
                continue;
            }
            let prove = self.excluded.contains(&p.digest);
            let r = Revisit {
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
    /// superseded ones are subtracted. Returns the excluded ones, parsed, for their complaints.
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
        let count = u64::try_from(self.counted.len()).unwrap_or(u64::MAX);
        if self.sums.count != count {
            return Err(VerifyError::BadAggregate {
                index: 0,
                reason: "commitment sums do not cover the counted set".into(),
            });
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

/// `verifier::verify_data` as it was, on this stream.
pub(in crate::verifier) fn verify_data(
    data: &ElectionData,
    id: &ElectionId,
    trusted: &TrustedWardens,
    check: TallyCheck<'_>,
    held: &TallyEvidence,
) -> Result<(VerifiedOutcome, CountedView), VerifyError> {
    let vks = check_key_set(&data.key_set, &data.organizer_sig, trusted, id)?;
    check_log(&vks, trusted, &data.manifest, &data.log)?;
    if data.batches.len() != data.log.len() {
        return Err(VerifyError::BatchCountMismatch {
            got: data.batches.len(),
            expected: data.manifest.batch_count,
        });
    }
    let lines: Vec<LogLine> = data.log.iter().map(LogLine::from).collect();
    let mut s = Stream::begin(&vks, trusted, served(data, &lines), check)?;
    for envelopes in &data.batches {
        s.batch(envelopes, None)?;
    }
    for (n, needs) in s.settle()? {
        let envelopes = usize::try_from(n)
            .ok()
            .and_then(|i| data.batches.get(i))
            .ok_or(VerifyError::BatchDataMismatch(n))?;
        let prove = s.revisit(n, &needs, envelopes)?;
        prove_held(&mut s, prove, &held.complaints)?;
    }
    let missing = check_held_bodies(&s, data)?;
    let done = s.finish()?;
    match missing {
        Some(digest) => Err(VerifyError::BodyMissing { digest }),
        None => Ok(done),
    }
}

fn check_held_bodies(s: &Stream<'_>, data: &ElectionData) -> Result<Option<Digest>, VerifyError> {
    let Some(v) = s.validator() else {
        return Ok(None);
    };
    let bodies = s.counted_bodies();
    let held = bodies
        .iter()
        .map(|b| {
            let env = usize::try_from(b.batch_no)
                .ok()
                .and_then(|n| data.batches.get(n)?.get(usize::try_from(b.position).ok()?));
            env.map(|e| (b, e))
                .ok_or(VerifyError::BatchDataMismatch(b.batch_no))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let hashes = parallel::map(&held, s.threads, |(b, env)| match env.validity_proof {
        None => Ok(None),
        Some(_) => {
            s.check_body(v, b, env)?;
            held_body_hash(env).map(Some).ok_or(VerifyError::BadBody {
                digest: b.digest,
                reason: "does not encode".into(),
            })
        }
    })
    .into_iter()
    .collect::<Result<Vec<_>, _>>()?;
    if let Some((b, _)) = bodies.iter().zip(&hashes).find(|(_, h)| h.is_none()) {
        return Ok(Some(b.digest));
    }
    if let Some(root) = s.proofs_root() {
        let pairs = (bodies.iter().zip(hashes)).filter_map(|(b, h)| Some((b.digest, h?)));
        if proofs_root_of(pairs) != root {
            return Err(TallyError::ProofsRootMismatch.into());
        }
    }
    Ok(None)
}

fn prove_held(
    s: &mut Stream<'_>,
    prove: Vec<(Digest, Package)>,
    held: &BTreeMap<(u8, Digest), Vec<u8>>,
) -> Result<(), VerifyError> {
    if prove.is_empty() {
        return Ok(());
    }
    let proven = {
        let cs = s.complaints();
        let items: Vec<_> = prove
            .iter()
            .map(|(d, pkg)| (d, pkg, s.listings(d)))
            .collect();
        let outcomes = parallel::map(&items, s.threads, |(d, pkg, listings)| {
            let (mut last, mut unserved) = (unproven(**d), false);
            for (i, e) in listings {
                match held
                    .get(&(*i, **d))
                    .and_then(|p| cs.check_served(*i, e, pkg, p))
                {
                    Some(Ok(())) => return Ok(true),
                    Some(Err(err)) => last = err,
                    None => unserved = true,
                }
            }
            if unserved { Ok(false) } else { Err(last) }
        });
        outcomes
            .into_iter()
            .collect::<Result<Vec<bool>, _>>()
            .map_err(VerifyError::Tally)?
    };
    for ((d, _), p) in prove.into_iter().zip(proven) {
        if p { s.proven(d) } else { s.unserved(d) }
    }
    Ok(())
}
