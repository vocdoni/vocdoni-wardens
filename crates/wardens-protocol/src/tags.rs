//! Hash and signature tags (D3). Each is used with the `"vocdoni-wardens v1 "` prefix.

/// Tags of `H(tag, m)`.
pub mod hash {
    pub const ELECTION_ID: &str = "election-id";
    pub const PARAMS: &str = "params";
    pub const WARDEN_ID: &str = "warden-id";
    pub const VOTER_ID: &str = "voter-id";
    pub const CENSUS: &str = "census";
    pub const DUMMIES: &str = "dummies";
    pub const SEED_COMMIT: &str = "seed-commit";
    pub const BALLOT_CTX: &str = wardens_crypto::hash::BALLOT_CTX_TAG;
    pub const PKG_DIGEST: &str = "pkg-digest";
    pub const BATCH_DIGEST: &str = "batch-digest";
    pub const KEY_SET_DIGEST: &str = "key-set-digest";
    pub const MANIFEST: &str = "manifest";
    pub const EXCLUSION: &str = "exclusion";
    pub const SELECTION_PROOF: &str = "selection-proof";
    pub const FLAG_DATA: &str = "flag-data";
    pub const ZERO_SET: &str = "zero-set";
    pub const ZERO_PROOF: &str = "zero-proof";
    pub const ZERO_PACKAGE: &str = "zero-package";
    pub const FREEZE: &str = "freeze";
    pub const TALLY_PROOF: &str = "tally-proof";
    pub const COMPLAINT_PROOF: &str = "complaint-proof";
    pub const TRANSFER: &str = "transfer";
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
    pub const PARTIAL: &str = "partial";
    pub const FREEZE_ACK: &str = "freeze-ack";
    pub const PARTIAL_PROVEN: &str = "partial-proven";
    pub const READY: &str = "ready";
    pub const NACK: &str = "custody-nack";
    pub const EXTEND: &str = "organizer-request/extend";
    pub const FLAG_KEY: &str = "flag-key";
    pub const ZERO_PACKAGE: &str = "zero-package";
}
