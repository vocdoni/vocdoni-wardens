//! In-memory `HubApi` serving protocol objects built with real keys.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use wardens_node::NodeError;
use wardens_node::hub_api::{FetchedCts, HubApi};
use wardens_protocol::batch::LogEntryInfo;
use wardens_protocol::freeze::{FreezeCertificate, FreezeRequest};
use wardens_protocol::package::BallotEnvelope;
use wardens_protocol::params::CensusEntry;
use wardens_protocol::tally::FinalManifest;
use wardens_protocol::wire::{
    BatchResponse, ElectionInfo, ErrorCode, FreezeResponse, FreezeSummary, LogResponse,
    ReadyResponse, ReadyStatus,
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
}

#[derive(Clone, Default)]
pub struct FakeHub(pub Arc<Mutex<State>>);

impl FakeHub {
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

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
            match (s.log.get(i), s.batches.get(i)) {
                (Some(e), Some(envs)) => Ok(BatchResponse {
                    entry: e.clone(),
                    envelopes: envs.clone(),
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
}
