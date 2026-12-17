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
