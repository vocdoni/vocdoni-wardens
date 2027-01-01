import ael
import ael.impl
import ael.ref

# ---------------------------------------------------------------------------------------------
# Intent
# ---------------------------------------------------------------------------------------------

ael.Requirement("universal_verifiability") {
    title = "Anyone re-checks an election"
    statement = "Anyone recomputes and checks an election's tally from public hub data against a wardens list they trust."
    description = "Native through wardens-sdk and wardens-cli, in browsers through wardens-sdk-wasm and the TypeScript SDK; SPEC.md section 7."
}

ael.Requirement("ballot_privacy") {
    title = "No single party reads a vote"
    statement = "Neither the hub nor fewer than theta wardens of the committee can open an individual ballot."
    description = "Masked Shamir shares under ML-KEM, lattice commitments, aggregate openings; SPEC.md sections 3, 9 and 15.3."
}

ael.Requirement("public_read_api") {
    title = "Public read API"
    statement = "The hub serves a read-only JSON view of elections, batches, ballots and results with an OpenAPI 3.1 document."
    description = "Prefix /explorer/v1; SPEC.md section 13.5."
}

ael.Requirement("post_election_retention") {
    title = "Keep only what an audit needs"
    statement = "Once an election has ended, its parties delete everything an audit does not need, at once: the hub keeps the audit core, wardens and the gate a minimal record."
    description = "Owner rulings of the retention delivery; SPEC.md section 13.7."
}

ael.Requirement("browser_clients") {
    title = "Browser clients"
    statement = "Browser and Node applications read, verify, organize and vote through a TypeScript SDK that runs the Rust code in WebAssembly."
}

ael.Requirement("election_groups") {
    title = "National votes as groups of shard elections"
    statement = "A vote larger than one election runs as census shard elections under one organizer-signed manifest pinned by its digest, and anyone sums the covered shards and names every shard not covered against a wardens list they trust."
    description = "Group id, manifest, rerun amendments and transcript in wardens-protocol; hub rules, verify_group and the CLI in SPEC.md section 5.4."
}

ael.Invariant("private_ciphertexts_stay_private") {
    title = "Ciphertexts never served publicly"
    category = "security"
    statement = "No public hub route serves a warden's delivery ciphertext, except inside the complaint blob that concerns it."
    description = "The cts table holds them for custody only; the explorer readers run under an SQLite authorizer that denies the table."
    scope = [ref.component("hub")]
}

ael.Invariant("hub_keeps_the_audit_core") {
    title = "The hub keeps the audit core"
    category = "security"
    statement = "After an election's terminal state the hub's purge leaves exactly its audit core: log, voters, every logged envelope and the ballot proofs of the counted set (a Failed election keeps none), the ballot policy, frozen sets, freeze, partials and result, and the complaints a frozen Ready lists."
    description = "Refusals, the quarantine and unfrozen Readys go; the stored ballot policy stays; a Failed election keeps why it failed. The full audit and both receipt checks pass afterwards."
    scope = [ref.component("hub")]
}

ael.Invariant("body_files_are_written_once") {
    title = "Ballot body files are written once"
    category = "security"
    statement = "A hub never changes the bytes at a ballot body address and commits a row only once its file is at its address with the directory entry fsynced. A file gets its address in the transaction that inserts its row, or before it for a body of the enqueue group in progress. Only the writer unlinks an address: after the commit that deleted or purged its row, or, for an address that got no row, once its group's transactions have ended. A crash leaves no row without its file and, after the next start, no file without its row."
    description = "The request writes and fsyncs a temporary file; the enqueue task hard-links its group's files and fsyncs their directories before the writer takes the group; the transaction links again what an unlink took meanwhile; the same bytes sent again replace the file by a rename; the start-up sweeps what a crash left, by the temporary names."
    scope = [ref.component("hub")]
}

ael.Invariant("group_objects_are_written_once") {
    title = "Group objects are written once and kept"
    category = "security"
    statement = "A hub stores a group manifest, a rerun amendment or a signed result only after checking its signature and bindings, never changes or deletes one, keeps one amendment per group, shard and attempt, and keeps them through every purge."
    description = "A second manifest under one group id is listed beside the first; the digest a reader pins says which one is the group."
    scope = [ref.component("hub")]
}

ael.Invariant("shards_wait_for_their_group") {
    title = "A shard neither opens nor closes outside its group"
    category = "security"
    statement = "An honest hub takes no ballot for a shard before its manifest is stored, refuses the organizer's close of a shard, and serves no shard result before the later of its end and its manifest's end."
    description = "Wardens do not know groups: a hub that forwards a close is caught only by observers that watched before the end."
    scope = [ref.component("hub")]
}

ael.Invariant("wardens_keep_no_ballot_data") {
    title = "Wardens keep no ballot data"
    category = "security"
    statement = "After its seed is destroyed a warden holds no ballot data of the election: only the election row and the publish-once messages."
    description = "The purge runs after the seed file is erased, never before, on every destruction path."
    scope = [ref.component("warden")]
}

ael.Invariant("warden_acks_only_checked_bodies") {
    title = "A warden acks only bodies it checked"
    category = "security"
    statement = "A warden acks a package only if it fetched the body the offer names, by address, and checked its eligibility, voter signature and proof itself, by end + CLOSE_SKEW of its own clock."
    description = "The verified set records each checked body before EnvelopesChecked names it; a body that fails is refused from every source; the order-dependent checks run on the stored bytes at the offer."
    scope = [ref.component("warden")]
}

ael.Invariant("gate_forgets_ended_elections") {
    title = "The gate forgets ended elections"
    category = "security"
    statement = "After an election's end, once the hub reports it terminal and in any case a day later, the gate holds no binding, counter or address hash of it."
    scope = [ref.component("gate")]
}

ael.Invariant("registry_is_not_a_trust_anchor") {
    title = "Hub registry is not trusted"
    category = "security"
    statement = "Verification never takes its trusted wardens from the hub being checked unless the caller asks for a self-consistency check."
    description = "A self-consistency report carries trustSource hub and is never shown as verified."
    scope = [ref.component("sdk_wasm"), ref.component("sdk_js"), ref.component("explorer"), ref.component("votingapp")]
}

ael.Invariant("refuted_means_proven_wrong") {
    title = "Refuted only on proven faults"
    category = "safety"
    statement = "A verification report says refuted only when authenticated data fails a check, never for missing data or a mismatched receipt."
    description = "Missing exclusion set, freeze or policy give notClosed or incomplete; a receipt with other params gives incomplete with receipt_params_mismatch."
    scope = [ref.component("sdk_wasm")]
}

ael.Invariant("no_test_hooks_shipped") {
    title = "No test hooks shipped"
    category = "security"
    statement = "Release binaries and the shipped WebAssembly module contain no test-hook code or exports."
    scope = [ref.component("hub"), ref.component("warden"), ref.component("sdk_wasm"), ref.component("daemons"), ref.component("tooling")]
}

ael.Constraint("no_cors_on_session") {
    title = "No CORS on the session"
    category = "security"
    statement = "The warden WebSocket session route never carries CORS headers; write routes carry them only with an explicit flag."
    scope = [ref.component("hub")]
}

# ---------------------------------------------------------------------------------------------
# Architecture
# ---------------------------------------------------------------------------------------------

ael.Component("crypto") {
    title = "Cryptographic primitives"
    statement = "Provides Shamir shares, lattice commitments, ML-KEM, ML-DSA and SLH-DSA wrappers and their parameter scripts."
    runtime = "in_process_rust_crate"
    forbids = [
        ael.Forbid(ref.component("protocol")) {reason = "Primitives stay free of protocol types."}
        ael.Forbid(ref.component("hub")) {reason = "Foundation layer never imports servers."}
        ael.Forbid(ref.component("warden")) {reason = "Foundation layer never imports servers."}
    ]
}

ael.Component("protocol") {
    title = "Protocol types and rules"
    statement = "Defines wire formats, packages, ceremonies, admission, tally and complaint rules shared by every party."
    runtime = "in_process_rust_crate"
    uses = [ael.Use(ref.component("crypto")) {purpose = "Signatures, shares, commitments and KEM"}]
    forbids = [
        ael.Forbid(ref.component("hub")) {reason = "Shared rules never depend on one party's server."}
        ael.Forbid(ref.component("warden")) {reason = "Shared rules never depend on one party's server."}
        ael.Forbid(ref.component("sdk")) {reason = "Clients build on the protocol, not the reverse."}
    ]
}

ael.Component("hub") {
    title = "Hub server"
    statement = "Registers wardens, admits and logs ballot batches, runs election lifecycles and serves the protocol and explorer APIs."
    runtime = "rust_binary_wardens_hub"
    uses = [
        ael.Use(ref.component("protocol")) {purpose = "Wire types, admission and tally rules"}
        ael.Use(ref.component("crypto")) {purpose = "Signature checks"}
    ]
    forbids = [ael.Forbid(ref.component("sdk")) {reason = "The server never depends on client code."}]
    satisfies = [ref.requirement("public_read_api"), ref.requirement("post_election_retention"), ref.requirement("election_groups")]
    preserves = [
        ref.invariant("private_ciphertexts_stay_private")
        ref.invariant("hub_keeps_the_audit_core")
        ref.invariant("body_files_are_written_once")
        ref.invariant("group_objects_are_written_once")
        ref.invariant("shards_wait_for_their_group")
    ]
}

ael.Component("warden") {
    title = "Warden node"
    statement = "Holds an election key share, takes custody of its own ciphertexts, files complaints and publishes partial sums."
    runtime = "rust_binary_warden"
    uses = [
        ael.Use(ref.component("protocol")) {purpose = "Ceremony, custody and tally rules"}
        ael.Use(ref.component("crypto")) {purpose = "KEM decapsulation and signatures"}
    ]
    satisfies = [ref.requirement("ballot_privacy"), ref.requirement("post_election_retention")]
    preserves = [ref.invariant("wardens_keep_no_ballot_data"), ref.invariant("warden_acks_only_checked_bodies")]
}

ael.Component("csp") {
    title = "Credential service library"
    statement = "Issues ML-DSA credentials that bind an election, a voter id and a weight after a pluggable condition passes."
    runtime = "in_process_rust_crate"
    uses = [ref.component("protocol"), ref.component("crypto")]
}

ael.Component("ballot") {
    title = "Ballot statement"
    statement = "Defines ballot modes, packing into lanes and the per-election policy bound into the election params."
    runtime = "in_process_rust_crate"
    uses = [ref.component("protocol"), ref.component("crypto")]
}

ael.Component("circuit") {
    title = "Ballot STARK circuit"
    statement = "Proves and verifies a ballot's validity with a Plonky3 STARK against the registered policy."
    runtime = "in_process_rust_crate"
    uses = [ref.component("ballot"), ref.component("protocol"), ref.component("crypto")]
}

ael.Component("complaint") {
    title = "Complaint proofs"
    statement = "Proves and verifies that a warden's ciphertext does not open, so a malformed ballot can be excluded."
    runtime = "in_process_rust_crate"
    uses = [ref.component("circuit"), ref.component("ballot"), ref.component("protocol"), ref.component("crypto")]
}

ael.Component("sumcheck_proof") {
    title = "Sumcheck ballot proof benchmark"
    statement = "Proves the ballot statement with Libra-masked sumchecks over a hash-based polynomial commitment, four backends, to measure against the ballot STARK; no party runs it."
    runtime = "in_process_rust_crate"
    uses = [
        ael.Use(ref.component("ballot")) {purpose = "Ballot modes, packing, witness encoding and public values"}
        ael.Use(ref.component("protocol")) {purpose = "Packages, params and the hedge domain"}
        ael.Use(ref.component("crypto")) {purpose = "Hashing and the lattice commitment"}
    ]
    forbids = [
        ael.Forbid(ref.component("hub")) {reason = "A measurement benchmark, wired into no party."}
        ael.Forbid(ref.component("warden")) {reason = "A measurement benchmark, wired into no party."}
        ael.Forbid(ref.component("sdk")) {reason = "A measurement benchmark, wired into no party."}
    ]
}

ael.Component("proof_aggr") {
    title = "Ballot proof aggregator (record-binding table)"
    statement = "Plonky3 batch-STARK aggregator of ballot-sumcheck-proof's algebraic checks over a chunk of ballots; verifier runs the native half through the split verifier and the STARK binds the records as preprocessed columns through the vendored digest mode."
    runtime = "in_process_rust_crate"
    uses = [
        ael.Use(ref.component("sumcheck_proof")) {purpose = "BallotRecord, RecordLayout and verify_record/verify_algebra"}
        ael.Use(ref.component("circuit")) {purpose = "Batch-STARK engine, PublicConfig, setup_with_digest, bounded decoder"}
        ael.Use(ref.component("ballot")) {purpose = "StarkElectionParams, Profile and public-values words_le helper"}
        ael.Use(ref.component("protocol")) {purpose = "Package, MAX_PROOF_BYTES ceiling"}
    ]
    forbids = [
        ael.Forbid(ref.component("hub")) {reason = "Library plus tests; no party reads it."}
        ael.Forbid(ref.component("warden")) {reason = "Library plus tests; no party reads it."}
        ael.Forbid(ref.component("sdk")) {reason = "Library plus tests; no party reads it."}
    ]
}

ael.Component("daemons") {
    title = "Production daemons"
    statement = "Builds the only hub and warden binaries, injecting the ballot STARK validator and complaint proofs; policies arrive with CreateElection."
    runtime = "rust_binaries"
    uses = [ref.component("hub"), ref.component("warden"), ref.component("circuit"), ref.component("complaint"), ref.component("ballot"), ref.component("protocol")]
}

ael.Component("sdk") {
    title = "Rust SDK"
    statement = "Gives organizers, voters, sequencers and auditors typed clients and a sans-IO flow shared with the WebAssembly build."
    runtime = "in_process_rust_crate"
    uses = [ref.component("protocol"), ref.component("crypto")]
    forbids = [
        ael.Forbid(ref.component("hub")) {reason = "Clients talk to the hub over HTTP only."}
        ael.Forbid(ref.component("warden")) {reason = "Clients talk to wardens through the hub only."}
    ]
    satisfies = [ref.requirement("universal_verifiability"), ref.requirement("election_groups")]
}

ael.Component("sdk_wasm") {
    title = "SDK WebAssembly module"
    statement = "Exposes the Rust SDK's verification, organizer, voter and CSP logic to JavaScript with typed reports."
    runtime = "wasm32_module_and_rlib"
    uses = [ref.component("sdk"), ref.component("protocol"), ref.component("circuit"), ref.component("complaint"), ref.component("ballot")]
    satisfies = [ref.requirement("universal_verifiability"), ref.requirement("browser_clients"), ref.requirement("election_groups")]
    preserves = [ref.invariant("refuted_means_proven_wrong"), ref.invariant("registry_is_not_a_trust_anchor")]
}

ael.Component("browser_prover") {
    title = "Browser prover bindings"
    statement = "Exposes the ballot STARK prover to browsers and the Node timing harness through wasm-bindgen."
    runtime = "wasm32_module"
    uses = [ref.component("circuit"), ref.component("ballot"), ref.component("protocol")]
}

ael.Component("cli") {
    title = "Verification CLI"
    statement = "Verifies an election or a receipt natively and prints the same report as the WebAssembly verifier."
    runtime = "rust_binary_wardens_cli"
    uses = [ael.Use(ref.component("sdk_wasm")) {purpose = "Native verify_election and check_receipt and their Report"}]
    satisfies = [ref.requirement("universal_verifiability"), ref.requirement("election_groups")]
}

ael.Component("sim") {
    title = "Load simulator"
    statement = "Runs whole elections in process or as subprocesses to measure throughput and check end-to-end behaviour."
    runtime = "rust_binary_wardens_sim"
    uses = [ref.component("hub"), ref.component("warden"), ref.component("sdk"), ref.component("protocol"), ref.component("crypto")]
}

ael.Component("test_harness") {
    title = "End-to-end test crates"
    statement = "Run full elections over real hubs and wardens, with real ballot proofs, as integration tests."
    runtime = "rust_test_crates"
}

ael.Component("sdk_js") {
    title = "TypeScript SDK"
    statement = "Provides the WardensSDK facade with JSON API clients, signers, organizer, voter, CSP and verifier services over WebAssembly."
    runtime = "npm_package_browser_and_node"
    uses = [ael.Use(ref.component("sdk_wasm")) {purpose = "All cryptography, encoding and verification run in the WebAssembly module"}]
    satisfies = [ref.requirement("browser_clients"), ref.requirement("universal_verifiability")]
    preserves = [ref.invariant("registry_is_not_a_trust_anchor")]
}

ael.Component("ui") {
    title = "Shared web UI"
    statement = "Gives both web apps their theme, layout and common components, the hub selection and the trusted wardens lists the reader or the operator supplies."
    runtime = "typescript_source_package"
    uses = [ael.Use(ref.component("sdk_js")) {purpose = "Hub URL normalisation, trust list parsing and fingerprints, the SDK instance and API reads"}]
    forbids = [ael.Forbid(ref.component("sdk_wasm")) {reason = "The apps reach WebAssembly only through the SDK runtime and its integrity pin."}]
    preserves = [ref.invariant("registry_is_not_a_trust_anchor")]
}

ael.Component("explorer") {
    title = "Web explorer"
    statement = "Shows any hub's elections, ballots and results and verifies them in the browser against a trusted wardens list."
    runtime = "static_spa_behind_nginx"
    uses = [
        ael.Use(ref.component("sdk_js")) {purpose = "API reads, trust lists and in-browser verification"}
        ael.Use(ref.component("ui")) {purpose = "Theme, layout, hub selection and trust list handling"}
    ]
    forbids = [ael.Forbid(ref.component("sdk_wasm")) {reason = "The explorer reaches WebAssembly only through the SDK runtime and its integrity pin."}]
    satisfies = [ref.requirement("universal_verifiability")]
    preserves = [ref.invariant("registry_is_not_a_trust_anchor")]
}

ael.Component("votingapp") {
    title = "Demo voting app"
    statement = "Creates demo elections and casts ballots in the browser with demo keys, linking each election and ballot to the explorer."
    runtime = "static_spa_behind_nginx"
    uses = [
        ael.Use(ref.component("sdk_js")) {purpose = "Organizer and voter services, trust lists and API reads"}
        ael.Use(ref.component("ui")) {purpose = "Theme, layout, hub selection and trust list handling"}
    ]
    forbids = [ael.Forbid(ref.component("sdk_wasm")) {reason = "The app reaches WebAssembly only through the SDK runtime and its integrity pin."}]
    preserves = [ref.invariant("registry_is_not_a_trust_anchor")]
}

ael.Component("gate") {
    title = "Mail and CSP gate"
    statement = "Mails invitation links for e-mail elections and issues CSP credentials behind a proof-of-work challenge, under abuse limits."
    runtime = "rust_binary_wardens_gate"
    uses = [
        ael.Use(ref.component("csp")) {purpose = "Credential issuance with its durable store"}
        ael.Use(ref.component("protocol")) {purpose = "Params, wire types and tags"}
        ael.Use(ref.component("crypto")) {purpose = "Voter keys from seeds"}
        ael.Use(ref.component("sdk")) {purpose = "Metadata validation, the invitation signature and the hub's HTTP client"}
    ]
    forbids = [
        ael.Forbid(ref.component("hub")) {reason = "The gate reaches its hub over HTTP only."}
        ael.Forbid(ref.component("warden")) {reason = "The gate never talks to wardens."}
    ]
    satisfies = [ref.requirement("post_election_retention")]
    preserves = [ref.invariant("gate_forgets_ended_elections")]
}

ael.Component("tooling") {
    title = "Repository scripts"
    statement = "Build the WebAssembly artifacts, check for test hooks and run smoke and population scripts against live hubs."
    runtime = "shell_and_node_scripts"
    preserves = [ref.invariant("no_test_hooks_shipped")]
}

# ---------------------------------------------------------------------------------------------
# Reasoning
# ---------------------------------------------------------------------------------------------

ael.Decision("private_ciphertexts") {
    title = "Ciphertexts off the public log"
    statement = "The public package carries a digest of each warden's ciphertext, and each warden receives only its own ciphertext."
    rationale = "A recorded public log would otherwise open every ballot if ML-KEM or MLWE ever broke; harvest now, decrypt later."
    governs = [ref.component("hub"), ref.component("warden"), ref.component("protocol")]
    motivated_by = [ref.requirement("ballot_privacy")]
    rejected_alternatives = {all_ciphertexts_public = "Long-term privacy toward the public would rest on ML-KEM as well as MLWE."}
}

ael.Decision("separate_explorer_api") {
    title = "Separate JSON explorer prefix"
    statement = "The JSON explorer API lives under its own prefix and reader connections, apart from the binary protocol API."
    rationale = "The protocol API serves postcard protocol types; a separate view can version, paginate and budget independently."
    governs = [ref.component("hub")]
    motivated_by = [ref.requirement("public_read_api")]
    rejected_alternatives = {
        content_negotiation = "Doubles every protocol handler and ties the explorer view to protocol versions."
        separate_backend = "A second process on the same SQLite file adds deployment and locking concerns."
    }
}

ael.Decision("sans_io_flow") {
    title = "One flow for native and WebAssembly"
    statement = "Every request the SDKs build or check comes from pure flow functions with an injected RNG, shared by native and WebAssembly clients."
    rationale = "The TypeScript SDK must produce bytes identical to the Rust SDK; conformance vectors check it."
    governs = [ref.component("sdk"), ref.component("sdk_wasm"), ref.component("sdk_js")]
    motivated_by = [ref.requirement("browser_clients")]
    rejected_alternatives = {typescript_crypto = "A second implementation would drift and could pass bad tallies."}
}

ael.Decision("user_selected_trust_anchor") {
    title = "The user selects the trust anchor"
    statement = "Verification requires a trusted wardens list the user or the explorer operator supplies, with its provenance and fingerprint in the report."
    rationale = "A list taken from the hub being checked lets that hub vouch for itself."
    governs = [ref.component("sdk_wasm"), ref.component("sdk_js"), ref.component("explorer")]
    motivated_by = [ref.invariant("registry_is_not_a_trust_anchor")]
    rejected_alternatives = {hub_fallback = "First-time visitors would see verified for a hub that invents its wardens."}
}

ael.Decision("verified_only_elections") {
    title = "Only verified elections exist"
    statement = "Every election carries a ballot STARK on every ballot, the policy travels with CreateElection and one pair of binaries serves it."
    rationale = "A mode without proofs lets a modified client move the tally, and policy files copied by hand made verified elections impossible to create from an app."
    governs = [ref.component("hub"), ref.component("warden"), ref.component("daemons")]
    rejected_alternatives = {policy_directories = "No app or script can create elections when every hub and warden needs a file installed first.", dropping_the_flag_bit = "Changes every params digest and election id for no gain."}
}

ael.Decision("digest_only_custody") {
    title = "Digest-only custody with addressed bodies"
    statement = "The custody offer names each package by digest and body hash; members fetch and check each body, addressed by the hash of its exact bytes, before the offer, and the freeze binds the root of the checked body hashes."
    rationale = "Offers that carried every proof to every member made hub egress and the single custody round the ingest bottleneck, while the trust each ack expresses needs only the checked bytes named."
    governs = [ref.component("hub"), ref.component("warden"), ref.component("protocol")]
    motivated_by = [ref.requirement("universal_verifiability")]
    rejected_alternatives = {
        push_bodies_on_the_session = "Keeps one copy per member on the hub's link, too slow for the targets."
        unbound_bodies = "Without proofs_root a freeze quorum would not attest which proof bytes it checked."
    }
}

ael.Decision("ballot_profile_p64x4") {
    title = "Ballot proofs under FRI profile P64x4"
    statement = "New ballot proofs use blowup 64, 4-to-1 folding, commit-phase grinding and caps of 32 digests (proof version 0xB6, protocol 13); P16x4 proofs of earlier elections are verified by auditors only."
    rationale = "Proofs more than a quarter smaller cut the hub's bandwidth and disk, and the profile keeps at least 100 proven bits under the DKT26 and the BCHKS25 correlated-agreement bounds, the latter also read literally."
    governs = [ref.component("circuit"), ref.component("ballot"), ref.component("sdk_wasm")]
    motivated_by = [ref.requirement("universal_verifiability")]
    rejected_alternatives = {keep_p16x4 = "Proofs of about 600 KB make every warden's download the ingest bottleneck.", proven_bits_under_dkt26_only = "The claim would rest on one recent preprint."}
}



ael.Decision("complaint_profile_p32x4") {
    title = "Complaint proofs under FRI profile P32x4"
    statement = "New complaint proofs use blowup 32, 4-to-1 folding, 36 queries, query, commit and batch proof of work of 20, 8 and 20 bits and caps of 32 digests (proof version 0xC6, proof suites B6 C6 and B7 C6), and a warden's proving slot takes 1.25 GiB; an election takes only the complaint version its suite names, so 0xC5 and 0xC7 complaints count only in elections whose ballot_rules name their suite, an auditor without the policy reports such a complaint incomplete, and hubs and wardens take 0xC6 only. Hubs and wardens refuse to start while a live election names a legacy suite: such elections are closed and tallied with the previous build before an upgrade."
    rationale = "Exclusions rest on the complaint proof, which kept 100 proven bits under DKT26 only; P32x4 keeps at least 100 under DKT26 and both BCHKS25 readings with an 18 percent smaller proof at under twice the prove time and memory. Complaints are rare, so their proving memory matters more than their size: it bounds how many a warden proves in parallel before the close."
    governs = [ref.component("complaint"), ref.component("ballot"), ref.component("sdk"), ref.component("sdk_wasm"), ref.component("hub"), ref.component("warden")]
    motivated_by = [ref.requirement("universal_verifiability")]
    rejected_alternatives = {more_pow_at_p16 = "Clears the bounds at the same speed but keeps 2.44 MB proofs.", p64x4 = "Shipped as 0xC7 in suite B7 C7: a 15 percent smaller proof, but 2.2 to 2.5 GB per proof cut a 24 GB warden's parallel complaint proofs by 45 to 74 percent, which makes failing an election by forced complaints cheaper.", p64x4_on_two_slots = "Keeping the 0xC7 prover and charging it two proving slots loses the same capacity.", p128 = "A 24 percent smaller proof needs 4.4 GB per proving slot, which an attacker can multiply by forcing complaints.", profile_from_the_version_byte = "An auditor would take a weaker 0xC5 complaint in a new election.", proving_by_suite_after_upgrade = "Keeps the 0xC5 prover alive in every warden for elections that can be tallied before the upgrade.", protocol_bump = "The suite in ballot_rules already makes every mismatched hub, warden and SDK refuse the election before any complaint."}
}

ael.Decision("proof_suite_b7c6") {
    title = "Proof suite B7 C6: smaller ballot proofs"
    statement = "New ballot proofs (version 0xB7) use T_ntt LogUp packing 8 and T_prod chunks of 8 NTT positions when the policy's prover-memory estimate with them is within the 1 GiB browser budget, else chunks of 16, under FRI profile P64x4q29: blowup 64, 29 queries, query, commit and batch proof of work of 22, 12 and 23 bits, a final polynomial of 128 coefficients and caps of 16 digests, and compact openings in the vendored p3-batch-stark: one quotient matrix per table and no preprocessed opening, the verifier evaluating the public preprocessed traces it keeps while the transcript still absorbs their commitment. Complaints stay at 0xC6. Each suite fixes its layout, profile and opening flow; 0xB5 and 0xB6 proofs and B7 C7 elections, whose 0xB7 ballot proofs differ only in their rules, are verified by auditors only, and hubs and wardens refuse to start while a live election names a legacy suite."
    rationale = "The owner puts proof size first: about a fifth smaller ballot proofs at the same memory and at least 100 proven bits on the weakest round under DKT26 and both BCHKS25 readings, with more margin than 0xB6."
    governs = [ref.component("circuit"), ref.component("ballot"), ref.component("complaint"), ref.component("sdk_wasm")]
    motivated_by = [ref.requirement("universal_verifiability")]
    rejected_alternatives = {one_matrix_per_height = "The hiding PCS adds random columns per matrix, so merged tables would need a new zero-knowledge argument and open at the union of points, for about 3 KB.", chunks_of_8_everywhere = "Refuses at creation wide policies that 0xB6 admits.", blowup_128 = "Needs 1.2 GB of browser memory at nu 16.", one_stage_ntt = "About four times the prove time at nu 16.", layout_from_global_constants = "Would silently change the statement of earlier suites."}
}

# ---------------------------------------------------------------------------------------------
# Behavior
# ---------------------------------------------------------------------------------------------

ael.Operation(ref.component("hub"), "serve_explorer_reads") {
    title = "Serve explorer reads"
    statement = "Answers JSON explorer reads from dedicated read-only connections within a work budget and bounded admission."
    errors = {
        busy_5030 = "Admission full; the caller may retry after Retry-After."
        over_budget_5031 = "The query exceeds the work budget; retrying will not help."
        bad_parameter_4000 = "Unknown, duplicate or malformed parameters are refused, never ignored."
    }
    satisfies = [ref.requirement("public_read_api")]
    preserves = [ref.invariant("private_ciphertexts_stay_private")]
}

ael.Operation(ref.component("sdk_wasm"), "verify_election") {
    title = "Verify an election"
    statement = "Streams an election's public data from a hub and returns a typed report: verified, refuted, incomplete or notClosed."
    errors = {
        receipt_params_mismatch = "A receipt whose params differ from the authenticated params gives incomplete, never refuted."
        missing_evidence = "Evidence published only at the tally gives notClosed while the election is open, else incomplete."
    }
    satisfies = [ref.requirement("universal_verifiability")]
    preserves = [ref.invariant("refuted_means_proven_wrong"), ref.invariant("registry_is_not_a_trust_anchor")]
}

# ---------------------------------------------------------------------------------------------
# Bindings
# ---------------------------------------------------------------------------------------------

impl.Bind(ref.component("crypto")) {owns = [impl.glob("crates/wardens-crypto/**")]}
impl.Bind(ref.component("protocol")) {owns = [impl.glob("crates/wardens-protocol/**")]}
impl.Bind(ref.component("hub")) {owns = [impl.glob("crates/wardens-hub/**")]}
impl.Bind(ref.component("warden")) {owns = [impl.glob("crates/wardens-node/**")]}
impl.Bind(ref.component("csp")) {owns = [impl.glob("crates/csp/**")]}
impl.Bind(ref.component("ballot")) {owns = [impl.glob("crates/wardens-ballot/**")]}
impl.Bind(ref.component("circuit")) {owns = [impl.glob("crates/wardens-circuit/**")]}
impl.Bind(ref.component("complaint")) {owns = [impl.glob("crates/wardens-complaint/**")]}
impl.Bind(ref.component("daemons")) {owns = [impl.glob("crates/wardens-daemons/**")]}
impl.Bind(ref.component("sumcheck_proof")) {owns = [impl.glob("crates/ballot-sumcheck-proof/**")]}
impl.Bind(ref.component("proof_aggr")) {owns = [impl.glob("crates/ballot-proof-aggr/**")]}
impl.Bind(ref.component("sdk")) {owns = [impl.glob("crates/wardens-sdk/**")]}
impl.Bind(ref.component("sdk_wasm")) {owns = [impl.glob("crates/wardens-sdk-wasm/**")]}
impl.Bind(ref.component("browser_prover")) {owns = [impl.glob("crates/wardens-wasm/**")]}
impl.Bind(ref.component("cli")) {owns = [impl.glob("crates/wardens-cli/**")]}
impl.Bind(ref.component("sim")) {owns = [impl.glob("crates/wardens-sim/**")]}
impl.Bind(ref.component("test_harness")) {
    owns = [impl.glob("crates/wardens-e2e/**"), impl.glob("crates/wardens-e2e-verified/**")]
}
impl.Bind(ref.component("sdk_js")) {owns = [impl.glob("packages/wardens-sdk-js/**")]}
impl.Bind(ref.component("ui")) {owns = [impl.glob("packages/wardens-ui/**")]}
impl.Bind(ref.component("explorer")) {owns = [impl.glob("apps/explorer/**")]}
impl.Bind(ref.component("votingapp")) {owns = [impl.glob("apps/votingapp/**")]}
impl.Bind(ref.component("gate")) {owns = [impl.glob("crates/wardens-gate/**")]}
impl.Bind(ref.component("tooling")) {owns = [impl.glob("scripts/**")]}

impl.Bind(ref.invariant("private_ciphertexts_stay_private")) {
    verified_by = [
        impl.symbol("no_explorer_answer_holds_a_ciphertext", "crates/wardens-hub/tests/explorer.rs", "Scans every explorer route's answer for the live ciphertexts of logged, quarantined, rejected, queued and refused packages")
        impl.symbol("each_member_is_offered_only_its_own_ciphertexts", "crates/wardens-hub/tests/admission_nack.rs", "Each warden's custody offer holds only its own ciphertext")
        impl.symbol("the_route_bytes_hold_none_of_the_ballots_ciphertexts", "crates/wardens-hub/tests/body_route.rs", "The body route's bytes for a submitted ballot hold none of its ciphertexts")
    ]
    unverified = [impl.Gap {reason = "The postcard protocol routes are not scanned for ciphertexts; a new route serving the cts table would pass."}]
}

impl.Bind(ref.invariant("refuted_means_proven_wrong")) {
    verified_by = [
        impl.symbol("a_forged_receipt_does_not_refute_an_honest_election", "crates/wardens-sdk-wasm/tests/fixtures.rs", "A receipt with altered params gives incomplete")
        impl.symbol("a_closing_election_without_an_exclusion_set_is_not_closed", "crates/wardens-sdk-wasm/tests/fixtures.rs", "Missing tally evidence is notClosed, not refuted")
        impl.symbol("one_altered_partial_is_refuted", "crates/wardens-sdk-wasm/tests/fixtures.rs", "Authenticated data that fails a check is refuted")
    ]
}

impl.Bind(ref.invariant("registry_is_not_a_trust_anchor")) {
    verified_by = [impl.symbol("the_self_consistency_check_uses_the_hub_warden_list", "crates/wardens-sdk-wasm/tests/fixtures.rs", "The hub's list is used only when the caller asks and the report says trustSource hub")]
    unverified = [impl.Gap {reason = "The explorer's no-fallback rule is covered by vitest and Playwright suites outside this binding."}]
}

impl.Bind(ref.invariant("no_test_hooks_shipped")) {
    verified_by = [impl.file("scripts/no-test-hooks.sh", "Fails when a release binary or the shipped wasm holds hook strings or exports; run in CI and image builds")]
}

impl.Bind(ref.constraint("no_cors_on_session")) {
    verified_by = [
        impl.symbol("write_routes_without_the_flag_carry_no_cors_headers", "crates/wardens-hub/tests/cors.rs", "Without --cors-write-origin no POST answer carries CORS headers")
        impl.symbol("write_routes_carry_cors_headers_for_the_write_origin_only", "crates/wardens-hub/tests/cors.rs", "With the flag, POSTs do and the session upgrade does not")
    ]
}

impl.Bind(ref.component("hub").operation("serve_explorer_reads")) {
    code = [impl.symbol("Readers", "crates/wardens-hub/src/explorer/reader.rs", "Explorer connections, authorizer, budget and admission")]
    verified_by = [impl.symbol("no_explorer_answer_holds_a_ciphertext", "crates/wardens-hub/tests/explorer.rs", "Every route answers without ciphertexts")]
    unverified = [impl.Gap {reason = "Admission and budget limits are checked by unit and integration tests not bound here."}]
}

impl.Bind(ref.component("sdk_wasm").operation("verify_election")) {
    code = [impl.symbol("verify_election", "crates/wardens-sdk-wasm/src/verify.rs", "Export entry point")]
    verified_by = [
        impl.symbol("a_forged_receipt_does_not_refute_an_honest_election", "crates/wardens-sdk-wasm/tests/fixtures.rs", "Receipt mismatch is incomplete")
        impl.symbol("an_election_without_a_manifest_is_not_closed", "crates/wardens-sdk-wasm/tests/fixtures.rs", "No manifest is notClosed")
    ]
}

impl.Bind(ref.invariant("hub_keeps_the_audit_core")) {
    verified_by = [
        impl.symbol("a_finished_election_keeps_exactly_the_audit_core", "crates/wardens-hub/tests/retention.rs", "Every purged table holds only audit-core rows; the triggers refuse a live election's and a listed complaint")
        impl.symbol("a_failed_election_keeps_why_it_failed", "crates/wardens-hub/tests/retention.rs", "A Failed election keeps its Readys, refused partials and flags")
        impl.symbol("verified_tally_and_voter_receipts", "crates/wardens-e2e/tests/e2e/verified_tally.rs", "The full audit with ballot proofs and both receipt checks pass on the purged hub")
        impl.symbol("finished_purge_keeps_only_counted_proofs_on_disk", "crates/wardens-hub/tests/retention.rs", "Only the counted set's proofs stay on disk; the superseded and excluded packages keep their envelopes")
        impl.symbol("failed_purge_keeps_no_proof", "crates/wardens-hub/tests/retention.rs", "A Failed election keeps every envelope and no proof")
    ]
}

impl.Bind(ref.invariant("body_files_are_written_once")) {
    verified_by = [
        impl.symbol("same_bytes_twice_already_queued_keeps_the_first_rows_file", "crates/wardens-hub/tests/body_files.rs", "Two submissions of the same bytes: the second is AlreadyQueued, its temporary file goes and the first row's file stays")
    ]
}

impl.Bind(ref.invariant("group_objects_are_written_once")) {
    verified_by = [
        impl.symbol("a_manifest_is_checked_stored_once_and_opens_its_shard", "crates/wardens-hub/tests/groups.rs", "Every refusal of a manifest, the same bytes again 200, other bytes 409, two manifests listed under one group id")
        impl.symbol("a_failed_shard_is_rerun_once_per_attempt", "crates/wardens-hub/tests/groups.rs", "An amendment accepted once per attempt at both hubs, the refusals of a fork, a gap, another census and a cause that does not fit, kept through the purge and a restart")
        impl.symbol("group_objects_are_written_once_and_claims_are_backfilled_by_the_migration", "crates/wardens-hub/tests/groups.rs", "The triggers refuse an update or delete; the migration backfills claims; a file with group objects does not go back to 20")
    ]
}

impl.Bind(ref.invariant("shards_wait_for_their_group")) {
    verified_by = [
        impl.symbol("a_manifest_is_checked_stored_once_and_opens_its_shard", "crates/wardens-hub/tests/groups.rs", "Ballots NotOpen without a manifest, close refused, results embargoed before the end")
        impl.symbol("a_four_shard_group_on_two_hubs_with_a_failed_shard_rerun", "crates/wardens-e2e/tests/e2e/groups.rs", "Real hubs and wardens: no early close or result, and an early close seen by a watcher is never counted")
    ]
}

impl.Bind(ref.invariant("warden_acks_only_checked_bodies")) {
    verified_by = [
        impl.symbol("acks_only_bodies_verified_here", "crates/wardens-node/tests/verified_set.rs", "A body failing its proof gets BatchRejected, no row and no ack")
        impl.symbol("a_rejected_body_fails_from_every_source", "crates/wardens-node/tests/verified_set.rs", "A rejected body is refused without a second read")
        impl.symbol("a_body_verified_at_end_plus_skew_plus_1_is_refused_in_a_late_offer", "crates/wardens-node/tests/verified_set.rs", "The late rule reads verified_at")
        impl.symbol("checked_is_sent_only_after_the_record_commits", "crates/wardens-node/tests/verified_set.rs", "EnvelopesChecked follows the record commit")
    ]
}

impl.Bind(ref.invariant("wardens_keep_no_ballot_data")) {
    verified_by = [
        impl.symbol("every_destruction_path_ends_in_a_purge_to_the_minimal_record", "crates/wardens-node/tests/retention.rs", "Finished, Failed, expiry, start-up and reconcile each leave only the minimal record")
        impl.symbol("an_interrupted_purge_keeps_the_seed_destroyed_and_the_next_start_finishes_it", "crates/wardens-node/tests/retention.rs", "The seed goes first; a cut purge resumes")
        impl.symbol("a_destroyed_election_is_purged_and_leaves_no_session_entry", "crates/wardens-node/tests/session.rs", "The purge task runs and the session forgets the election")
        impl.symbol("a_destroyed_election_binds_no_manifest_and_signs_no_report", "crates/wardens-node/tests/retention.rs", "A purged log never reads as an empty one: no manifest is bound, no Ready signed")
    ]
}

impl.Bind(ref.invariant("gate_forgets_ended_elections")) {
    verified_by = [impl.symbol("the_sweep_forgets_ended_elections_and_past_months", "crates/wardens-gate/tests/gate.rs", "Terminal after the end, or a day later, every binding and counter of the election goes")]
}
