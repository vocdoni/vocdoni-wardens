// Types of `#wasm-glue`, the wasm-bindgen `--target web` glue in wasm/ (a build output), limited
// to what src/runtime/ops.ts calls. A new export gets its declaration here and its entry there.

export class TrustedSet {
  free(): void;
  describe(): string;
}

export class SecretKey {
  free(): void;
  destroy(): void;
  export_seed(): Uint8Array;
  public_key(): Uint8Array;
  sign_request(
    request_json: string,
    body: Uint8Array,
    message: Uint8Array,
    public_package?: Uint8Array | null,
    params?: Uint8Array | null
  ): Uint8Array;
}

/** An election draft: its description and the authoritative bytes (SDK spec §4). */
export class PreparedOut {
  free(): void;
  describe(): string;
  params(): Uint8Array;
  census(): Uint8Array;
  policy(): Uint8Array | undefined;
}

/** A key set opened against the trusted list and the organizer's signature. */
export class KeySet {
  free(): void;
  describe(): string;
  params(): Uint8Array;
}

/** A verified election's policy, bound to its key set's params. */
export class Policy {
  free(): void;
  describe(): string;
  decode_tally(lanes: BigUint64Array): BigUint64Array;
}

export function initSync(module: { module: WebAssembly.Module }): unknown;

export function versions(): string;
export function self_test(): string;
export function memory_bytes(): number;
export function trusted_parse(text: string): TrustedSet;
export function key_generate(extractable: boolean): SecretKey;
export function key_from_seed(seed: Uint8Array, extractable: boolean): SecretKey;
export function sign_request_check(
  request_json: string,
  body: Uint8Array,
  message: Uint8Array,
  public_package?: Uint8Array | null,
  params?: Uint8Array | null
): string;
export function signing_message(tag: string, body: Uint8Array): Uint8Array;
export function verify_signature(
  pk: Uint8Array,
  tag: string,
  body: Uint8Array,
  sig: Uint8Array
): void;
export function voter_id(pk: Uint8Array): string;
export function decode_api_error(bytes: Uint8Array): string;
export function decode_wardens(bytes: Uint8Array): string;
export function decode_election_state(bytes: Uint8Array): string;
export function decode_result(bytes: Uint8Array): string;
export function decode_package_status(bytes: Uint8Array): string;
export function decode_submit_response(bytes: Uint8Array): string;
export function receipt_check(receipt_json: string): string;
export function verify_election(
  hub_url: string,
  election_id_hex: string,
  trusted_list_text: string,
  trust_source: string,
  check_ballot_proofs: boolean,
  receipt_hex: string | null | undefined,
  expected_params_hex: string | null | undefined,
  on_progress: ((progress: unknown) => void) | undefined
): Promise<unknown>;
export function check_receipt(
  hub_url: string,
  election_id_hex: string,
  pkg_digest_hex: string,
  trusted_list_text: string,
  trust_source: string,
  expected_params_hex: string
): Promise<unknown>;
export function verify_election_bytes(
  transcript: Uint8Array,
  election_id_hex: string,
  trusted_list_text: string,
  trust_source: string,
  check_ballot_proofs: boolean,
  receipt_hex?: string | null,
  expected_params_hex?: string | null
): Promise<unknown>;

export function election_prepare(
  config_json: string,
  organizer_pk: Uint8Array,
  wardens_response: Uint8Array | null | undefined,
  trusted: TrustedSet,
  now: bigint
): PreparedOut;
export function prepared_check(
  params: Uint8Array,
  census: Uint8Array,
  policy: Uint8Array | null | undefined,
  organizer_pk: Uint8Array,
  trusted: TrustedSet,
  now: bigint,
  expected_json?: string | null
): PreparedOut;
export function election_open_params(
  election_info: Uint8Array,
  election_id_hex: string,
  organizer_pk: Uint8Array
): string;
export function election_create_signing(params: Uint8Array): string;
export function election_create_request(
  params: Uint8Array,
  census: Uint8Array,
  sig: Uint8Array,
  trusted: TrustedSet,
  now: bigint
): Uint8Array;
export function election_create_response(bytes: Uint8Array, params: Uint8Array): string;
export function close_signing(election_id_hex: string, issued_at: bigint): string;
export function close_request(
  election_id_hex: string,
  issued_at: bigint,
  sig: Uint8Array,
  organizer_pk: Uint8Array
): Uint8Array;
export function close_response(bytes: Uint8Array): string;
export function extend_signing(election_id_hex: string, tally_deadline: bigint): string;
export function extend_request(
  election_id_hex: string,
  tally_deadline: bigint,
  sig: Uint8Array,
  organizer_pk: Uint8Array
): Uint8Array;
export function extend_response(bytes: Uint8Array): string;
// Voter and CSP exports (crates/wardens-sdk-wasm/src/{voter,csp}.rs).

export class PendingBallot {
  free(): void;
  destroy(): void;
  signing(): string;
  public_package(): Uint8Array;
  finish(sig: Uint8Array): Uint8Array;
}

export function keyset_open(
  election_info: Uint8Array,
  election_id_hex: string,
  trusted: TrustedSet,
  theta_rule: boolean,
  allow_theta_one: boolean,
  expected_params?: Uint8Array | null,
  expected_organizer?: Uint8Array | null
): KeySet;
export function policy_open(bytes: Uint8Array, keys: KeySet): Policy;
export function policy_view(bytes: Uint8Array, lanes?: BigUint64Array | null): string;
export function census_weight(
  census_response: Uint8Array,
  keys: KeySet,
  voter_id_hex: string
): bigint;
export function credential_open(credential: Uint8Array, keys: KeySet, voter_pk: Uint8Array): bigint;
export function cast_at(keys: KeySet, now: bigint, min?: bigint | null): bigint;
export function ballot_prepare(
  keys: KeySet,
  voter_pk: Uint8Array,
  votes: BigUint64Array,
  weight: bigint,
  castAt: bigint,
  credential?: Uint8Array | null
): PendingBallot;
export function ballot_prepare_verified(
  keys: KeySet,
  policy: Policy,
  voter_pk: Uint8Array,
  votes: BigUint64Array,
  weight: bigint,
  castAt: bigint,
  credential?: Uint8Array | null
): PendingBallot;
export function envelope_describe(envelope: Uint8Array, keys: KeySet): string;
export function submit_request(election_id_hex: string, envelope: Uint8Array): Uint8Array;
export function batch_certified(
  keys: KeySet,
  batch_digests_response: Uint8Array,
  pkg_digest_hex: string,
  trusted: TrustedSet
): string;
export function credential_signing(
  election_id_hex: string,
  voter_id_hex: string,
  weight: bigint
): string;
export function credential_assemble(
  election_id_hex: string,
  voter_id_hex: string,
  weight: bigint,
  sig: Uint8Array,
  csp_pk: Uint8Array
): Uint8Array;
export function credential_verify(
  credential: Uint8Array,
  csp_pk: Uint8Array,
  election_id_hex: string,
  voter_id_hex: string
): bigint;

// Election descriptions, ballots by question, verification codes and gate invitations.
export function metadata_build(draft_json: string): string;
export function metadata_open(doc: Uint8Array, params: Uint8Array, election_id_hex: string): string;
export function metadata_layout(doc: Uint8Array): string;
export function group_open(
  objects: Uint8Array,
  group_id_hex: string,
  manifest_digest_hex: string,
  loopback_http: boolean
): string;
export function group_manifest_check(canonical: Uint8Array, loopback_http: boolean): string;
export function group_shard_of(
  organizer_pk_hex: string,
  group_nonce_hex: string,
  voter_id_hex: string,
  shards: number
): number;
export function group_amend_decode(canonical: Uint8Array, loopback_http: boolean): string;
export function group_transcript_hex(manifest_digest_hex: string, records_json: string): string;
export function verify_group(
  hub_url: string,
  group_id_hex: string,
  manifest_digest_hex: string,
  trusted_list_text: string,
  check_ballot_proofs: boolean,
  parallel: number,
  observations_json: string | null | undefined,
  loopback_http: boolean,
  allowed_hubs_json: string | null | undefined
): Promise<unknown>;
export function metadata_nonce_hex(doc: Uint8Array): string;
export function ballot_encode(doc: Uint8Array, answers_json: string): BigUint64Array;
export function tally_decode(
  doc: Uint8Array,
  params: Uint8Array,
  tally: BigUint64Array,
  counted: bigint
): string;
export function params_digest(params: Uint8Array): string;
export function receipt_code_encode(pkg_digest_hex: string, params: Uint8Array): string;
export function receipt_code_decode(code: string): string;
export function receipt_code_resolve(code: string, election_info: Uint8Array): string;
export function gate_invitations_signing(election_id_hex: string, invitations_json: string): string;
