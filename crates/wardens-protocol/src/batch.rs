//! Batches and custody (D6): `D_b`, log heads, acks, certificates and their verification.
use std::collections::BTreeSet;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::{Digest, WardenSigningKey, h};

use crate::ElectionId;
use crate::encoding::Writer;
use crate::error::CustodyError;
use crate::package::pkg_digest;
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};

/// `D_b = H("batch-digest", election_id || K || pkgDigest_1 || ... || pkgDigest_K)`.
pub fn batch_digest(election_id: &ElectionId, pkg_digests: &[Digest]) -> Digest {
    let mut w = Writer::with_capacity(36 + 32 * pkg_digests.len());
    w.raw(election_id).len_prefix(pkg_digests.len());
    for d in pkg_digests {
        w.raw(d);
    }
    h(ht::BATCH_DIGEST, &[&w.finish()])
}

/// `pkgDigest` of every package, in submission order.
pub fn package_digests(packages: &[Vec<u8>]) -> Vec<Digest> {
    packages.iter().map(|p| pkg_digest(p)).collect()
}

/// `log_head_genesis = H("manifest", election_id || params_digest || key_set_digest)`.
pub fn log_head_genesis(
    election_id: &ElectionId,
    params_digest: &Digest,
    key_set_digest: &Digest,
) -> Digest {
    h(ht::MANIFEST, &[election_id, params_digest, key_set_digest])
}

/// `log_head_n = H("manifest", log_head_{n-1} || batch_no || D_b)`.
pub fn log_head_next(prev: &Digest, batch_no: u32, d_b: &Digest) -> Digest {
    h(ht::MANIFEST, &[prev, &batch_no.to_le_bytes(), d_b])
}

/// Body of tag `ack`: `election_id || batch_no || prev_head || D_b || K`.
pub fn ack_body(
    election_id: &ElectionId,
    batch_no: u32,
    prev_head: &Digest,
    d_b: &Digest,
    k: u32,
) -> Vec<u8> {
    let mut w = Writer::with_capacity(104);
    w.raw(election_id)
        .u32(batch_no)
        .raw(prev_head)
        .raw(d_b)
        .u32(k);
    w.finish()
}

/// Body of tag `custody-nack`: `election_id || batch_no || prev_head || d_b || i || count ||
/// pkgDigest*` (sorted).
pub fn nack_body(
    election_id: &ElectionId,
    batch_no: u32,
    prev_head: &Digest,
    d_b: &Digest,
    index: u8,
    bad: &[Digest],
) -> Vec<u8> {
    let mut w = Writer::with_capacity(105 + 32 * bad.len());
    w.raw(election_id)
        .u32(batch_no)
        .raw(prev_head)
        .raw(d_b)
        .u8(index)
        .len_prefix(bad.len());
    for d in bad {
        w.raw(d);
    }
    w.finish()
}

/// Verified elections: warden `index` acks nothing of the offered batch because the listed
/// packages do not open for it (SPEC.md "Admission-time complaints"). No proof yet: the warden
/// proves each complaint afterwards, and the hub holds the packages in quarantine meanwhile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyNack {
    pub election_id: ElectionId,
    pub batch_no: u32,
    pub prev_head: Digest,
    pub d_b: Digest,
    pub index: u8,
    pub bad: Vec<Digest>,
    pub sig: Vec<u8>,
}

impl CustodyNack {
    #[allow(clippy::too_many_arguments)]
    pub fn create<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        batch_no: u32,
        prev_head: Digest,
        d_b: Digest,
        index: u8,
        mut bad: Vec<Digest>,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<CustodyNack, wardens_crypto::CryptoError> {
        bad.sort_unstable();
        bad.dedup();
        let body = nack_body(&election_id, batch_no, &prev_head, &d_b, index, &bad);
        let sig = sk.sign(st::NACK, &body, rng)?;
        Ok(CustodyNack {
            election_id,
            batch_no,
            prev_head,
            d_b,
            index,
            bad,
            sig,
        })
    }

    /// Signer = `committee[index-1]` per `trusted`, a sorted non-empty list.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), CustodyError> {
        if self.election_id != params.election_id {
            return Err(CustodyError::WrongElection);
        }
        if self.bad.is_empty() || !self.bad.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
            return Err(CustodyError::AckMismatch);
        }
        let member = params
            .member(self.index)
            .ok_or(CustodyError::BadIndex(self.index))?;
        let pk = trusted.get(member).ok_or(CustodyError::UntrustedSigner)?;
        let body = nack_body(
            &self.election_id,
            self.batch_no,
            &self.prev_head,
            &self.d_b,
            self.index,
            &self.bad,
        );
        pk.verify(st::NACK, &body, &self.sig)
            .map_err(CustodyError::Signature)
    }
}

/// `CustodyAck` (D6.5.5). Attests storage, not validity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyAck {
    pub election_id: ElectionId,
    pub batch_no: u32,
    pub prev_head: Digest,
    pub d_b: Digest,
    pub k: u32,
    pub index: u8,
    pub sig: Vec<u8>,
}

impl CustodyAck {
    #[allow(clippy::too_many_arguments)]
    pub fn create<R: CryptoRng + ?Sized>(
        election_id: ElectionId,
        batch_no: u32,
        prev_head: Digest,
        d_b: Digest,
        k: u32,
        index: u8,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<CustodyAck, wardens_crypto::CryptoError> {
        let sig = sk.sign(
            st::ACK,
            &ack_body(&election_id, batch_no, &prev_head, &d_b, k),
            rng,
        )?;
        Ok(CustodyAck {
            election_id,
            batch_no,
            prev_head,
            d_b,
            k,
            index,
            sig,
        })
    }

    /// Signer = `committee[index-1]` per `trusted`; signature over this ack's own fields.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), CustodyError> {
        if self.election_id != params.election_id {
            return Err(CustodyError::WrongElection);
        }
        let member = params
            .member(self.index)
            .ok_or(CustodyError::BadIndex(self.index))?;
        let pk = trusted.get(member).ok_or(CustodyError::UntrustedSigner)?;
        let body = ack_body(
            &self.election_id,
            self.batch_no,
            &self.prev_head,
            &self.d_b,
            self.k,
        );
        pk.verify(st::ACK, &body, &self.sig)
            .map_err(CustodyError::Signature)
    }

    fn matches(&self, cert: &CustodyCertificate) -> bool {
        self.election_id == cert.election_id
            && self.batch_no == cert.batch_no
            && self.prev_head == cert.prev_head
            && self.d_b == cert.d_b
            && self.k == cert.k
    }
}

/// `CustodyCertificate {election_id, batch_no, prev_head, D_b, K, acks}` (D6.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyCertificate {
    pub election_id: ElectionId,
    pub batch_no: u32,
    pub prev_head: Digest,
    pub d_b: Digest,
    pub k: u32,
    pub acks: Vec<CustodyAck>,
}

impl CustodyCertificate {
    /// D6.9 (signature part): at most ν acks, each matching the certificate fields, and the
    /// first ack of each committee position verifies; they cover >= q **distinct** positions.
    /// A repeated position counts once and its signature is not checked.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), CustodyError> {
        if self.election_id != params.election_id {
            return Err(CustodyError::WrongElection);
        }
        if self.k == 0 {
            return Err(CustodyError::EmptyBatch);
        }
        // Count first: an honest certificate holds at most one ack per member, so a longer list
        // costs no signature check.
        if self.acks.len() > usize::from(params.nu) {
            return Err(CustodyError::TooManyAcks {
                got: self.acks.len(),
                nu: params.nu,
            });
        }
        let mut positions = BTreeSet::new();
        for ack in &self.acks {
            if !ack.matches(self) {
                return Err(CustodyError::AckMismatch);
            }
            if positions.insert(ack.index) {
                ack.verify(params, trusted)?;
            }
        }
        if positions.len() < usize::from(params.quorum_q) {
            return Err(CustodyError::InsufficientQuorum {
                got: positions.len(),
                quorum: params.quorum_q,
            });
        }
        Ok(())
    }

    /// D6.9 with the packages: recompute `K` and `D_b` from the bytes, then [`Self::verify`].
    pub fn verify_with_packages(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        packages: &[Vec<u8>],
    ) -> Result<(), CustodyError> {
        self.verify_with_digests(params, trusted, &package_digests(packages))
    }

    /// D6.9 with the batch's package digests in position order (`GET /batches/{n}/digests`):
    /// `K` and `D_b` from the digests, then [`Self::verify`].
    pub fn verify_with_digests(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        digests: &[Digest],
    ) -> Result<(), CustodyError> {
        if u32::try_from(digests.len()).ok() != Some(self.k) {
            return Err(CustodyError::CountMismatch);
        }
        if batch_digest(&self.election_id, digests) != self.d_b {
            return Err(CustodyError::DigestMismatch);
        }
        self.verify(params, trusted)
    }
}

/// One entry of `GET /v1/elections/{id}/log` (D7.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntryInfo {
    pub batch_no: u32,
    pub prev_head: Digest,
    pub d_b: Digest,
    pub k: u32,
    pub cert: CustodyCertificate,
    pub log_head: Digest,
}

/// Verifies a full log from genesis: positions 0..n, the head chain, every certificate bound to
/// its entry. Returns the final head (genesis for an empty log).
pub fn verify_log(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    genesis: &Digest,
    entries: &[LogEntryInfo],
) -> Result<Digest, CustodyError> {
    verify_log_from(params, trusted, 0, genesis, entries)
}

/// [`verify_log`] for the suffix of a log that starts at position `first`, chained from `head`
/// (the already verified head after `first` entries). Returns the final head.
pub fn verify_log_from(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    first: u32,
    head: &Digest,
    entries: &[LogEntryInfo],
) -> Result<Digest, CustodyError> {
    let mut head = *head;
    for (i, e) in entries.iter().enumerate() {
        let n = u32::try_from(i)
            .ok()
            .and_then(|i| first.checked_add(i))
            .ok_or(CustodyError::LogPosition(u32::MAX))?;
        if e.batch_no != n {
            return Err(CustodyError::LogPosition(e.batch_no));
        }
        if e.prev_head != head || log_head_next(&head, n, &e.d_b) != e.log_head {
            return Err(CustodyError::HeadChain(n));
        }
        verify_cert_in_entry(&e.cert, e)?;
        e.cert.verify(params, trusted)?;
        head = e.log_head;
    }
    Ok(head)
}

/// D6.9 last bullet: the log has an entry with this certificate's `batch_no`, `prev_head`, `D_b`, `K`.
pub fn verify_cert_in_log(
    cert: &CustodyCertificate,
    entries: &[LogEntryInfo],
) -> Result<(), CustodyError> {
    let e = usize::try_from(cert.batch_no)
        .ok()
        .and_then(|i| entries.get(i))
        .ok_or(CustodyError::CertNotInLog(cert.batch_no))?;
    verify_cert_in_entry(cert, e)
}

fn verify_cert_in_entry(cert: &CustodyCertificate, e: &LogEntryInfo) -> Result<(), CustodyError> {
    if cert.batch_no != e.batch_no
        || cert.prev_head != e.prev_head
        || cert.d_b != e.d_b
        || cert.k != e.k
    {
        return Err(CustodyError::CertNotInLog(cert.batch_no));
    }
    Ok(())
}
