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
    /// `cd_i = H("kem-ct", ct_i)`: what the public package holds in place of a ciphertext.
    pub const KEM_CT: &str = "kem-ct";
    pub const BATCH_DIGEST: &str = "batch-digest";
    pub const KEY_SET_DIGEST: &str = "key-set-digest";
    pub const MANIFEST: &str = "manifest";
    pub const EXCLUSION: &str = "exclusion";
    /// Retired: the counted set as one list hash. Kept so the string is never reused.
    pub const COUNTED_SET: &str = "counted-set";
    /// The counted-set digest over its Merkle root (`crate::freeze::counted_set_digest`).
    pub const COUNTED_ROOT: &str = "counted-root";
    /// An inner node of the counted-set Merkle tree (`crate::freeze::CountedTree`).
    pub const COUNTED_NODE: &str = "counted-node";
    /// The commitment sums of the counted set (`crate::tally::CommitmentSums::digest`).
    pub const COMMITMENT_SUMS: &str = "commitment-sums";
    pub const COMPLAINT_PROOF: &str = "complaint-proof";
    pub const AGGREGATE_RANDOMNESS: &str = "aggregate-randomness";
    pub const TRANSFER: &str = "transfer";
    /// Retired: a warden's local key for an envelope that passed its offer checks. Kept so the
    /// string is never reused.
    pub const OFFER_CHECK: &str = "offer-check";
    /// The CSP's per-identity store key (`csp` crate issuer).
    pub const CSP_IDENTITY: &str = "csp-identity";
    /// The CDT digest inside the lattice profile bytes (`wardens_crypto::lattice`).
    pub const LATTICE_CDT: &str = wardens_crypto::hash::LATTICE_CDT_TAG;
    /// The prover-randomness hedge of the complaint proof (`wardens-complaint`).
    pub const COMPLAINT_HEDGE: &str = "complaint-hedge";
    /// The digest of the complaint statement's public inputs (`wardens-complaint`).
    pub const COMPLAINT_SEED_STATEMENT: &str = "complaint-seed-statement";
    /// The prover-randomness hedge of the ballot STARK (`wardens-circuit`).
    pub const STARK_HEDGE: &str = "stark-hedge";
    /// The ballot prover's hedge input, from its witness and package (`wardens-circuit`).
    pub const BALLOT_HEDGE: &str = "ballot-hedge";
    /// The prover-randomness hedge of the sumcheck ballot proof (`ballot-sumcheck-proof`).
    pub const SUMCHECK_HEDGE: &str = "sumcheck-hedge";
    /// The organizer nonce of an election with a description: `H(tag, document bytes)`.
    pub const ELECTION_METADATA: &str = "election-metadata";
    /// The digest of a gate invitation list (`wardens_sdk::gate::invitations_body`).
    pub const GATE_INVITATIONS: &str = "gate-invitations";
    /// A group's partition and window (`crate::group::group_roll`).
    pub const GROUP_ROLL: &str = "group-roll";
    /// A group's id over its organizer, nonce and roll (`crate::group::group_id`).
    pub const GROUP_ID: &str = "group-id";
    /// The hash rule's shard of a voter (`crate::group::shard_of`).
    pub const GROUP_SHARD: &str = "group-shard";
    /// The digest that pins a group manifest (`crate::group::manifest_digest`).
    pub const GROUP_MANIFEST: &str = "group-manifest";
    /// A group's final-state transcript (`crate::group::group_transcript`).
    pub const GROUP_RESULT: &str = "group-result";
    /// The params every original shard shares (`crate::group::GroupCommon::digest`).
    pub const GROUP_COMMON: &str = "group-common";
    /// A ballot body's address (`crate::body::body_hash`).
    pub const BODY: &str = "body";
    /// A leaf of the proofs tree, `pkg_digest || body_hash` (`crate::proofs::leaf`).
    pub const PROOFS_LEAF: &str = "proofs-leaf";
    /// An inner node of the proofs tree (`crate::proofs::ProofsTree`).
    pub const PROOFS_NODE: &str = "proofs-node";
}

/// Tags of signed messages `"vocdoni-wardens v1 " + tag || 0x00 || body`.
pub mod sig {
    pub const CREATE: &str = "organizer-request/create";
    /// Retired: the close over `election_id` alone, replayable once `start` passed. Kept so the
    /// string is never reused.
    pub const CLOSE: &str = "organizer-request/close";
    /// The close over `election_id || issued_at` (`crate::params::close_body`).
    pub const CLOSE_AT: &str = "organizer-request/close-at";
    pub const BALLOT: &str = "ballot";
    pub const SESSION: &str = "session";
    pub const KEY_CEREMONY: &str = "key-ceremony";
    pub const ACK: &str = "ack";
    /// Retired: the unverified tally's exclusion report. Kept so the string is never reused.
    pub const EXCLUSION_REPORT: &str = "exclusion-report";
    pub const ABSTAIN: &str = "abstain";
    pub const PARTIAL: &str = "partial-aggregate";
    /// Retired: the freeze ack without the commitment sums. Kept so the string is never reused.
    pub const FREEZE_ACK: &str = "freeze-ack";
    /// The freeze ack over the freeze with its commitment sums (`crate::freeze::freeze_ack_body`).
    pub const FREEZE_ACK_SUMS: &str = "freeze-ack-sums";
    /// The freeze ack with its proofs root (`crate::freeze::freeze_ack_body`).
    pub const FREEZE_ACK_PROOFS: &str = "freeze-ack-proofs";
    pub const READY: &str = "ready";
    pub const NACK: &str = "custody-nack";
    /// A warden's complaint upload (`crate::complaint::upload_body`).
    pub const COMPLAINT_UPLOAD: &str = "complaint-upload";
    /// A warden's proving progress before its Ready (`crate::complaint::progress_body`).
    pub const READY_PROGRESS: &str = "ready-progress";
    pub const EXTEND: &str = "organizer-request/extend";
    /// A CSP credential over `eid || voter_id || weight` (`crate::credential`).
    pub const CSP_CREDENTIAL: &str = "csp-credential";
    /// An organizer's invitation request to a mail gate (`wardens_sdk::gate::invitations_body`).
    pub const GATE_INVITATIONS: &str = "gate/invitations";
    /// A group manifest (`crate::group::sign_manifest`).
    pub const GROUP: &str = "organizer-request/group";
    /// A shard's rerun (`crate::group::sign_amend`).
    pub const GROUP_AMEND: &str = "organizer-request/group-amend";
    /// A group's transcript (`crate::group::sign_result`).
    pub const GROUP_RESULT: &str = "organizer-request/group-result";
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
    hash::KEM_CT,
    hash::BATCH_DIGEST,
    hash::KEY_SET_DIGEST,
    hash::MANIFEST,
    hash::EXCLUSION,
    hash::COUNTED_SET,
    hash::COUNTED_ROOT,
    hash::COUNTED_NODE,
    hash::COMMITMENT_SUMS,
    hash::COMPLAINT_PROOF,
    hash::AGGREGATE_RANDOMNESS,
    hash::TRANSFER,
    hash::OFFER_CHECK,
    hash::CSP_IDENTITY,
    hash::LATTICE_CDT,
    hash::COMPLAINT_HEDGE,
    hash::COMPLAINT_SEED_STATEMENT,
    hash::STARK_HEDGE,
    hash::BALLOT_HEDGE,
    hash::SUMCHECK_HEDGE,
    hash::ELECTION_METADATA,
    hash::GATE_INVITATIONS,
    hash::GROUP_ROLL,
    hash::GROUP_ID,
    hash::GROUP_SHARD,
    hash::GROUP_MANIFEST,
    hash::GROUP_RESULT,
    hash::GROUP_COMMON,
    hash::BODY,
    hash::PROOFS_LEAF,
    hash::PROOFS_NODE,
    sig::CREATE,
    sig::CLOSE,
    sig::CLOSE_AT,
    sig::BALLOT,
    sig::SESSION,
    sig::KEY_CEREMONY,
    sig::ACK,
    sig::EXCLUSION_REPORT,
    sig::ABSTAIN,
    sig::PARTIAL,
    sig::FREEZE_ACK,
    sig::FREEZE_ACK_SUMS,
    sig::FREEZE_ACK_PROOFS,
    sig::READY,
    sig::NACK,
    sig::COMPLAINT_UPLOAD,
    sig::READY_PROGRESS,
    sig::EXTEND,
    sig::CSP_CREDENTIAL,
    sig::GATE_INVITATIONS,
    sig::GROUP,
    sig::GROUP_AMEND,
    sig::GROUP_RESULT,
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::ALL;
    use wardens_crypto::lattice::{DST_KAT, DST_MATRIX, DST_MATRIX_SEED, DST_R};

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

    /// No tag holds the 0x00 that ends a signing tag, and none equals a lattice DST suffix.
    #[test]
    fn tags_are_prefix_free_and_clear_of_the_lattice_domains() {
        let prefix = wardens_crypto::DOMAIN_PREFIX.as_bytes();
        for tag in ALL {
            assert!(!tag.as_bytes().contains(&0), "{tag}");
            for dst in [DST_MATRIX_SEED, DST_MATRIX, DST_R, DST_KAT] {
                assert_ne!(dst, [prefix, tag.as_bytes()].concat(), "{tag}");
            }
        }
    }

    /// The tags that live in other crates keep their strings.
    #[test]
    fn tags_of_other_crates_are_unchanged() {
        assert_eq!(super::hash::LATTICE_CDT, "lattice-cdt");
        assert_eq!(super::hash::COMPLAINT_HEDGE, "complaint-hedge");
        assert_eq!(
            super::hash::COMPLAINT_SEED_STATEMENT,
            "complaint-seed-statement"
        );
        assert_eq!(super::hash::STARK_HEDGE, "stark-hedge");
        assert_eq!(super::hash::BALLOT_HEDGE, "ballot-hedge");
        assert_eq!(super::hash::SUMCHECK_HEDGE, "sumcheck-hedge");
    }

    /// The tags the SDK, the hub and the gate share with browsers keep their strings.
    #[test]
    fn election_text_and_gate_tags_are_pinned() {
        assert_eq!(super::hash::ELECTION_METADATA, "election-metadata");
        assert_eq!(super::hash::GATE_INVITATIONS, "gate-invitations");
        assert_eq!(super::sig::GATE_INVITATIONS, "gate/invitations");
    }

    /// The protocol 14 tags hubs, wardens and verifiers share keep their strings.
    #[test]
    fn body_and_proofs_tags_are_pinned() {
        assert_eq!(super::hash::BODY, "body");
        assert_eq!(super::hash::PROOFS_LEAF, "proofs-leaf");
        assert_eq!(super::hash::PROOFS_NODE, "proofs-node");
        assert_eq!(super::sig::FREEZE_ACK_PROOFS, "freeze-ack-proofs");
    }

    /// The group tags browsers and other hubs hash and verify keep their strings.
    #[test]
    fn group_tags_are_pinned() {
        assert_eq!(super::hash::GROUP_ROLL, "group-roll");
        assert_eq!(super::hash::GROUP_ID, "group-id");
        assert_eq!(super::hash::GROUP_SHARD, "group-shard");
        assert_eq!(super::hash::GROUP_MANIFEST, "group-manifest");
        assert_eq!(super::hash::GROUP_RESULT, "group-result");
        assert_eq!(super::hash::GROUP_COMMON, "group-common");
        assert_eq!(super::sig::GROUP, "organizer-request/group");
        assert_eq!(super::sig::GROUP_AMEND, "organizer-request/group-amend");
        assert_eq!(super::sig::GROUP_RESULT, "organizer-request/group-result");
    }
}
