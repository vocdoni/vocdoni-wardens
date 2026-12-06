//! In-memory `HubApi` serving protocol objects built with real keys.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use wardens_node::NodeError;
use wardens_node::hub_api::HubApi;
use wardens_protocol::batch::LogEntryInfo;
use wardens_protocol::freeze::{FreezeCertificate, FreezeRequest};
use wardens_protocol::selection::SelectionOutput;
use wardens_protocol::tally::{ExclusionSet, FinalManifest};
use wardens_protocol::wire::{
    BatchResponse, CensusResponse, ElectionInfo, ErrorCode, ExclusionsResponse, FreezeResponse,
    FreezeSummary, LogResponse, ReadyResponse, ReadyStatus,
};
use wardens_protocol::zero::ZeroPackage;
use wardens_protocol::{Digest, ElectionId};

#[derive(Default)]
pub struct State {
    pub info: Option<ElectionInfo>,
    pub log: Vec<LogEntryInfo>,
    pub batches: Vec<Vec<Vec<u8>>>,
    pub manifest: Option<FinalManifest>,
    pub set: Option<ExclusionSet>,
    pub unreachable: bool,
    pub log_calls: usize,
    /// Batch numbers requested with `GET /batches/{n}`, in order.
    pub batch_calls: Vec<u32>,
    pub freeze_request: Option<FreezeRequest>,
    pub certificate: Option<FreezeCertificate>,
    /// Complaint proofs by `(index, package digest)`.
    pub complaints: BTreeMap<(u8, Digest), Vec<u8>>,
    pub rolls: Option<CensusResponse>,
    pub zero_packages: Vec<ZeroPackage>,
    /// The selection served now, and every one a test made, by flag-data digest and count.
    pub selection: Option<SelectionOutput>,
    pub selections: BTreeMap<(Digest, u32), SelectionOutput>,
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
                return Err(NodeError::Http("connection refused (fake)".into()));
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

    async fn log(&self, id: &ElectionId) -> Result<LogResponse, NodeError> {
        self.check(id)?;
        self.with(|s| {
            s.log_calls += 1;
            Ok(LogResponse {
                entries: s.log.clone(),
            })
        })
    }

    async fn batch(&self, id: &ElectionId, n: u32) -> Result<BatchResponse, NodeError> {
        self.check(id)?;
        self.with(|s| {
            s.batch_calls.push(n);
            let i = n as usize;
            match (s.log.get(i), s.batches.get(i)) {
                (Some(e), Some(p)) => Ok(BatchResponse {
                    entry: e.clone(),
                    packages: p.clone(),
                    proofs: if s.info.as_ref().is_some_and(|i| i.params.verified()) {
                        vec![vec![1]; p.len()]
                    } else {
                        vec![]
                    },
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

    async fn exclusions(&self, id: &ElectionId) -> Result<ExclusionsResponse, NodeError> {
        self.check(id)?;
        Ok(self.with(|s| ExclusionsResponse {
            frozen_reports: vec![],
            late_reports: vec![],
            set: s.set.clone(),
        }))
    }

    async fn freeze(&self, id: &ElectionId) -> Result<FreezeResponse, NodeError> {
        self.check(id)?;
        Ok(self.with(|s| FreezeResponse {
            summary: s.freeze_request.as_ref().map(FreezeSummary::of),
            certificate: s.certificate.clone(),
        }))
    }

    async fn ready(&self, id: &ElectionId, index: u8) -> Result<ReadyResponse, NodeError> {
        self.check(id)?;
        self.with(|s| {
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
        Ok(ReadyStatus {
            stored: true,
            complete: true,
            missing: Vec::new(),
        })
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

    async fn census(&self, id: &ElectionId) -> Result<CensusResponse, NodeError> {
        self.check(id)?;
        self.with(|s| s.rolls.clone())
            .ok_or_else(|| NodeError::Hub {
                code: ErrorCode::NotFound,
                detail: "no census".into(),
            })
    }

    async fn zero_package(&self, id: &ElectionId, dealer: u8) -> Result<ZeroPackage, NodeError> {
        self.check(id)?;
        self.with(|s| s.zero_packages.iter().find(|z| z.dealer == dealer).cloned())
            .ok_or_else(|| NodeError::Hub {
                code: ErrorCode::NotFound,
                detail: "no zero package".into(),
            })
    }

    async fn selection(&self, id: &ElectionId) -> Result<SelectionOutput, NodeError> {
        self.check(id)?;
        self.with(|s| s.selection.clone())
            .ok_or_else(|| NodeError::Hub {
                code: ErrorCode::NotFound,
                detail: "no selection".into(),
            })
    }
}
