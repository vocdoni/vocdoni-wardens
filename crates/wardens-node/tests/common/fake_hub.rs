//! In-memory `HubApi` serving protocol objects built with real keys, the bodies it holds by
//! address, and the announcements a hub pushes; it records the warden's `EnvelopesChecked`.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use wardens_node::NodeError;
use wardens_node::hub_api::{BodyAnswer, FetchedCts, HubApi};
use wardens_protocol::batch::LogEntryInfo;
use wardens_protocol::body::{body_bytes, body_hash};
use wardens_protocol::freeze::{FreezeCertificate, FreezeRequest};
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    BatchResponse, ElectionInfo, ErrorCode, FreezeResponse, FreezeSummary, HubToWarden,
    LogResponse, ReadyResponse, ReadyStatus, WardenToHub,
};
use wardens_protocol::{Digest, ElectionId};

#[derive(Default)]
pub struct State {
    pub info: Option<ElectionInfo>,
    /// The census served for each election, which may be a different one than `info`'s.
    pub censuses: BTreeMap<ElectionId, Vec<CensusEntry>>,
    pub log: Vec<LogEntryInfo>,
    pub batches: Vec<Vec<BallotEnvelope>>,
    /// The full form of the packages of each batch, which only the hub holds.
    pub full: Vec<Vec<Vec<u8>>>,
    pub manifest: Option<FinalManifest>,
    /// The ballot policy served for each election, which may differ from the signed one.
    pub policies: BTreeMap<ElectionId, Vec<u8>>,
    /// `GET /policy` requests served.
    pub policy_calls: usize,
    pub unreachable: bool,
    /// Answers a status that is not an `ApiError`, as a proxy in front of a hub can.
    pub bad_answer: bool,
    pub log_calls: usize,
    /// The `from` of each `GET /log`, in order.
    pub log_from: Vec<u32>,
    /// Answers the whole log whatever `from` asks (a hub older than the parameter).
    pub ignore_from: bool,
    /// Batch numbers requested with `GET /batches/{n}`, in order.
    pub batch_calls: Vec<u32>,
    pub freeze_request: Option<FreezeRequest>,
    pub certificate: Option<FreezeCertificate>,
    /// Complaint proofs by `(index, package digest)`.
    pub complaints: BTreeMap<(u8, Digest), Vec<u8>>,
    /// `complaint` answers `Busy` this many more times.
    pub complaint_busy: u32,
    /// Served instead of the summary of `freeze_request`, if set.
    pub summary: Option<FreezeSummary>,
    /// `GET /readys/{i}` requests served.
    pub ready_calls: usize,
    /// Served by `ready_status` instead of "stored and complete", if set.
    pub ready_status: Option<ReadyStatus>,
    /// The node's committee index: `ciphertexts` serves its own `ct_i`.
    pub my_index: u8,
    /// Batch numbers asked for with `FetchCiphertexts`, in order.
    pub cts_calls: Vec<u32>,
    /// Edits every `Ciphertexts` answer before it is served (a dishonest hub).
    pub cts_edit: Option<fn(&mut FetchedCts)>,
    /// `ciphertexts` fails as a lost session this many more times.
    pub cts_lost: u32,
    /// Bodies by address: those of every offer and batch served.
    pub bodies: BTreeMap<Digest, Vec<u8>>,
    /// The address of each package's body, by package digest.
    pub body_of: BTreeMap<Digest, Digest>,
    /// Addresses asked for with `GET /bodies/{hash}`, in order, and the token of each.
    pub body_calls: Vec<(Digest, [u8; 32])>,
    /// Chosen bodies answered with this instead (a failing or lying hub).
    pub body_answers: BTreeMap<Digest, BodyAnswer>,
    /// Warden-initiated frames sent on the session (`EnvelopesChecked`).
    pub sent: Vec<WardenToHub>,
}

/// One `EnvelopesChecked`: the verified digests and the failed ones with their codes.
pub type Checked = (Vec<Digest>, Vec<(Digest, ErrorCode)>);

#[derive(Clone, Default)]
pub struct FakeHub(pub Arc<Mutex<State>>);

impl FakeHub {
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    /// Holds `env`'s body (its package in the public form) and returns its address.
    pub fn put_body(&self, env: &BallotEnvelope) -> Digest {
        self.with(|s| s.put_body(env))
    }

    /// An `EnvelopesAvailable` of `envs` at `seq`s from `first_seq`, whose bodies it now holds.
    pub fn announce(
        &self,
        election_id: ElectionId,
        first_seq: u64,
        envs: &[BallotEnvelope],
    ) -> HubToWarden {
        let items = self.with(|s| {
            (envs.iter().zip(first_seq..))
                .map(|(e, seq)| {
                    let h = s.put_body(e);
                    let len = s.bodies[&h].len() as u32;
                    (
                        wardens_protocol::package::pkg_digest(&e.package),
                        h,
                        len,
                        seq,
                    )
                })
                .collect()
        });
        HubToWarden::EnvelopesAvailable {
            election_id,
            first_seq,
            items,
        }
    }

    /// Every `EnvelopesChecked` received, in order: `(verified, failed)`.
    pub fn checked(&self) -> Vec<Checked> {
        self.with(|s| {
            (s.sent.iter())
                .filter_map(|m| match m {
                    WardenToHub::EnvelopesChecked {
                        verified, failed, ..
                    } => Some((verified.clone(), failed.clone())),
                    _ => None,
                })
                .collect()
        })
    }
}

impl State {
    /// [`FakeHub::put_body`] under the lock.
    pub fn put_body(&mut self, env: &BallotEnvelope) -> Digest {
        let bytes = body_bytes(env).unwrap();
        let h = body_hash(&bytes);
        self.body_of
            .insert(wardens_protocol::package::pkg_digest(&env.package), h);
        self.bodies.insert(h, bytes);
        h
    }
}

impl FakeHub {
    fn check(&self, id: &ElectionId) -> Result<(), NodeError> {
        self.with(|s| {
            if s.unreachable {
                return Err(NodeError::Unreachable("connection refused (fake)".into()));
            }
            if s.bad_answer {
                return Err(NodeError::Http("hub answered HTTP 502 (fake)".into()));
            }
            match &s.info {
                Some(i) if i.params.election_id == *id => Ok(()),
                _ => Err(NodeError::Hub {
                    code: ErrorCode::NotFound,
                    detail: "unknown election".into(),
                }),
            }
        })
    }
}

impl HubApi for FakeHub {
    async fn election(&self, id: &ElectionId) -> Result<ElectionInfo, NodeError> {
        self.check(id)?;
        self.with(|s| {
            let mut info = s.info.clone().unwrap();
            info.batch_count = s.log.len() as u32;
            Ok(info)
        })
    }

    async fn policy(&self, id: &ElectionId) -> Result<Vec<u8>, NodeError> {
        self.with(|s| {
            if s.unreachable {
                return Err(NodeError::Unreachable("connection refused (fake)".into()));
            }
            s.policy_calls += 1;
            s.policies.get(id).cloned().ok_or(NodeError::Hub {
                code: ErrorCode::NotFound,
                detail: "no policy".into(),
            })
        })
    }

    async fn census(&self, id: &ElectionId) -> Result<Vec<CensusEntry>, NodeError> {
        self.with(|s| {
            if s.unreachable {
                return Err(NodeError::Unreachable("connection refused (fake)".into()));
            }
            s.censuses.get(id).cloned().ok_or(NodeError::Hub {
                code: ErrorCode::NotFound,
                detail: "unknown election".into(),
            })
        })
    }

    async fn log(&self, id: &ElectionId, from: u32) -> Result<LogResponse, NodeError> {
        self.check(id)?;
        self.with(|s| {
            s.log_calls += 1;
            s.log_from.push(from);
            let from = if s.ignore_from { 0 } else { from as usize };
            Ok(LogResponse {
                entries: s.log.get(from..).unwrap_or_default().to_vec(),
            })
        })
    }

    async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, NodeError> {
        self.check(id)?;
        self.with(|s| {
            s.batch_calls.push(n);
            let i = n as usize;
            match (s.log.get(i).cloned(), s.batches.get(i).cloned()) {
                (Some(entry), Some(envs)) => Ok(BatchResponse {
                    entry,
                    body_hashes: envs.iter().map(|e| s.put_body(e)).collect(),
                    envelopes: (envs.into_iter())
                        .map(|e| BallotEnvelope {
                            validity_proof: None,
                            ..e
                        })
                        .collect(),
                }),
                _ => Err(NodeError::Hub {
                    code: ErrorCode::NotFound,
                    detail: "no such batch".into(),
                }),
            }
        })
    }

    async fn manifest(&self, id: &ElectionId) -> Result<Option<FinalManifest>, NodeError> {
        self.check(id)?;
        Ok(self.with(|s| s.manifest.clone()))
    }

    async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, NodeError> {
        self.check(id)?;
        Ok(self.with(|s| FreezeResponse {
            summary: s
                .summary
                .clone()
                .or_else(|| s.freeze_request.as_ref().map(FreezeSummary::of)),
            certificate: s.certificate.clone(),
        }))
    }

    async fn ready(&self, id: &ElectionId, index: u8) -> Result<ReadyResponse, NodeError> {
        self.check(id)?;
        self.with(|s| {
            s.ready_calls += 1;
            s.freeze_request
                .as_ref()
                .and_then(|r| r.readys.iter().find(|x| x.index == index).cloned())
        })
        .map(|ready| ReadyResponse {
            ready,
            complete: true,
        })
        .ok_or_else(|| NodeError::Hub {
            code: ErrorCode::NotFound,
            detail: "no stored Ready".into(),
        })
    }

    async fn ready_status(&self, id: &ElectionId, _index: u8) -> Result<ReadyStatus, NodeError> {
        self.check(id)?;
        Ok(self
            .with(|s| s.ready_status.clone())
            .unwrap_or(ReadyStatus {
                stored: true,
                complete: true,
                missing: Vec::new(),
            }))
    }

    async fn complaint(
        &self,
        id: &ElectionId,
        index: u8,
        digest: &Digest,
    ) -> Result<Vec<u8>, NodeError> {
        self.check(id)?;
        let busy = self.with(|s| {
            let busy = s.complaint_busy > 0;
            s.complaint_busy = s.complaint_busy.saturating_sub(1);
            busy
        });
        if busy {
            return Err(NodeError::Hub {
                code: ErrorCode::Busy,
                detail: "answers fill the budget (fake)".into(),
            });
        }
        self.with(|s| s.complaints.get(&(index, *digest)).cloned())
            .ok_or_else(|| NodeError::Hub {
                code: ErrorCode::NotFound,
                detail: "no stored complaint".into(),
            })
    }

    async fn ciphertexts(
        &self,
        id: &ElectionId,
        n: u32,
        d_b: &Digest,
    ) -> Result<FetchedCts, NodeError> {
        self.check(id)?;
        self.with(|s| {
            s.cts_calls.push(n);
            if s.cts_lost > 0 {
                s.cts_lost -= 1;
                return Err(NodeError::Unreachable("session lost (fake)".into()));
            }
            let params = &s.info.as_ref().unwrap().params;
            let (entry, packages) = match (s.log.get(n as usize), s.full.get(n as usize)) {
                (Some(e), Some(full)) if e.d_b == *d_b => (e, full.clone()),
                _ => {
                    return Err(NodeError::Hub {
                        code: ErrorCode::NotFound,
                        detail: "no such batch".into(),
                    });
                }
            };
            let cts = super::own_cts(params, s.my_index, &packages);
            let mut f = FetchedCts {
                election_id: *id,
                batch_no: n,
                d_b: entry.d_b,
                index: s.my_index,
                cts: packages
                    .iter()
                    .map(|p| super::digest_in(params, p))
                    .zip(cts)
                    .collect(),
            };
            if let Some(edit) = s.cts_edit {
                edit(&mut f);
            }
            Ok(f)
        })
    }

    async fn body(
        &self,
        id: &ElectionId,
        hash: &Digest,
        max: usize,
        exact: Option<usize>,
        token: &[u8; 32],
    ) -> Result<BodyAnswer, NodeError> {
        // Served from the files alone: no election lookup.
        let _ = (id, exact);
        self.with(|s| {
            if s.unreachable {
                return Err(NodeError::Unreachable("connection refused (fake)".into()));
            }
            s.body_calls.push((*hash, *token));
            if let Some(a) = s.body_answers.get(hash) {
                return Ok(a.clone());
            }
            match s.bodies.get(hash) {
                Some(b) if b.len() > max => Err(NodeError::Http("response body too large".into())),
                Some(b) => Ok(BodyAnswer::Bytes(b.clone())),
                None => Ok(BodyAnswer::NotFound),
            }
        })
    }

    fn notify(&self, msg: WardenToHub) {
        self.with(|s| s.sent.push(msg));
    }
}
