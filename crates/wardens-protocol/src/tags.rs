//! Hash and signature tags (D3). Each is used with the `"vocdoni-wardens v1 "` prefix.

/// Tags of `H(tag, m)`.
pub mod hash {
    pub const ELECTION_ID: &str = "election-id";
    pub const PARAMS: &str = "params";
    pub const WARDEN_ID: &str = "warden-id";
    pub const VOTER_ID: &str = "voter-id";
    pub const CENSUS: &str = "census";
    pub const SEED_COMMIT: &str = "seed-commit";
    pub const BALLOT_CTX: &str = wardens_crypto::hash::BALLOT_CTX_TAG;
    pub const PKG_DIGEST: &str = "pkg-digest";
    pub const BATCH_DIGEST: &str = "batch-digest";
    pub const KEY_SET_DIGEST: &str = "key-set-digest";
    pub const MANIFEST: &str = "manifest";
    pub const EXCLUSION: &str = "exclusion";
    pub const COUNTED_SET: &str = "counted-set";
    pub const COMPLAINT_PROOF: &str = "complaint-proof";
    pub const AGGREGATE_RANDOMNESS: &str = "aggregate-randomness";
    pub const TRANSFER: &str = "transfer";
    /// The CSP's per-identity store key (`csp` crate issuer).
    pub const CSP_IDENTITY: &str = "csp-identity";
}

/// Tags of signed messages `"vocdoni-wardens v1 " + tag || 0x00 || body`.
pub mod sig {
    pub const CREATE: &str = "organizer-request/create";
    pub const CLOSE: &str = "organizer-request/close";
    pub const BALLOT: &str = "ballot";
    pub const SESSION: &str = "session";
    pub const KEY_CEREMONY: &str = "key-ceremony";
    pub const ACK: &str = "ack";
    pub const EXCLUSION_REPORT: &str = "exclusion-report";
    pub const ABSTAIN: &str = "abstain";
    pub const PARTIAL: &str = "partial-aggregate";
    pub const FREEZE_ACK: &str = "freeze-ack";
    pub const READY: &str = "ready";
    pub const NACK: &str = "custody-nack";
    pub const EXTEND: &str = "organizer-request/extend";
    /// A CSP credential over `eid || voter_id || weight` (`crate::credential`).
    pub const CSP_CREDENTIAL: &str = "csp-credential";
}

/// Every tag above, hash and signature alike; they share one namespace under the prefix.
pub const ALL: &[&str] = &[
    hash::ELECTION_ID,
    hash::PARAMS,
    hash::WARDEN_ID,
    hash::VOTER_ID,
    hash::CENSUS,
    hash::SEED_COMMIT,
    hash::BALLOT_CTX,
    hash::PKG_DIGEST,
    hash::BATCH_DIGEST,
    hash::KEY_SET_DIGEST,
    hash::MANIFEST,
    hash::EXCLUSION,
    hash::COUNTED_SET,
    hash::COMPLAINT_PROOF,
    hash::AGGREGATE_RANDOMNESS,
    hash::TRANSFER,
    hash::CSP_IDENTITY,
    sig::CREATE,
    sig::CLOSE,
    sig::BALLOT,
    sig::SESSION,
    sig::KEY_CEREMONY,
    sig::ACK,
    sig::EXCLUSION_REPORT,
    sig::ABSTAIN,
    sig::PARTIAL,
    sig::FREEZE_ACK,
    sig::READY,
    sig::NACK,
    sig::EXTEND,
    sig::CSP_CREDENTIAL,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::ALL;

    /// `ALL` lists every tag constant of this file, and no two tags are equal.
    #[test]
    fn every_tag_is_listed_and_unique() {
        let source = include_str!("tags.rs");
        let declared = source
            .lines()
            .filter(|l| l.trim_start().starts_with("pub const ") && l.contains(": &str"))
            .count();
        assert_eq!(ALL.len(), declared);
        assert_eq!(ALL.iter().collect::<BTreeSet<_>>().len(), ALL.len());
    }
}
