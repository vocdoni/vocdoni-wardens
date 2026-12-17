import type * as Glue from '#wasm-glue';
import type { HandleTable } from './handles';
import type { HandleRef } from './protocol';
import type { Role } from './types';

/** What an op sees inside its instance. */
export interface OpContext {
  glue: typeof Glue;
  handles: HandleTable;
  /** Posts a progress value to the caller of the running call. */
  progress(value: unknown): void;
}

/** One RPC entry: the roles allowed to run it and its body, run in the instance. */
export interface OpDef<A extends unknown[], R> {
  readonly roles: readonly Role[];
  run(ctx: OpContext, ...args: A): R;
}

const def = <A extends unknown[], R>(
  roles: readonly Role[],
  run: (ctx: OpContext, ...args: A) => R
): OpDef<A, R> => ({ roles, run });

const ANY: readonly Role[] = ['keys', 'work', 'verify'];
const KEYS: readonly Role[] = ['keys'];
// Hub bytes and other untrusted input are parsed only where no seed lives.
const UNTRUSTED: readonly Role[] = ['work', 'verify'];
const VERIFY: readonly Role[] = ['verify'];

type Bytes = Uint8Array;
type Key = HandleRef<'SecretKey'>;
type Trusted = HandleRef<'TrustedSet'>;

const key = (ctx: OpContext, ref: Key) => ctx.handles.get<Glue.SecretKey>(ref, 'SecretKey');

/**
 * The RPC table: an op's name, its roles and the export it calls. Adding a WASM export to the
 * runtime is one entry here (and its type in glue.d.ts); the host's types follow from it.
 */
export const OPS = {
  free: def(ANY, ({ handles }, ref: HandleRef) => handles.free(ref)),
  destroy_all: def(ANY, ({ handles }) => handles.destroyAll()),

  versions: def(ANY, ({ glue }) => glue.versions()),
  self_test: def(ANY, ({ glue }) => glue.self_test()),
  memory_bytes: def(ANY, ({ glue }) => glue.memory_bytes()),

  trusted_parse: def(UNTRUSTED, ({ glue, handles }, text: string) =>
    handles.add('TrustedSet', glue.trusted_parse(text))
  ),
  /** `trusted_parse(text).describe()` with the set freed at once. */
  trusted_describe: def(UNTRUSTED, ({ glue }, text: string) => {
    const set = glue.trusted_parse(text);
    try {
      return set.describe();
    } finally {
      set.free();
    }
  }),
  'TrustedSet.describe': def(UNTRUSTED, ({ handles }, set: Trusted) =>
    handles.get<Glue.TrustedSet>(set, 'TrustedSet').describe()
  ),

  key_generate: def(KEYS, ({ glue, handles }, extractable: boolean) =>
    handles.add('SecretKey', glue.key_generate(extractable))
  ),
  key_from_seed: def(KEYS, ({ glue, handles }, seed: Bytes, extractable: boolean) =>
    handles.add('SecretKey', glue.key_from_seed(seed, extractable))
  ),
  'SecretKey.public_key': def(KEYS, (ctx, ref: Key) => key(ctx, ref).public_key()),
  'SecretKey.export_seed': def(KEYS, (ctx, ref: Key) => key(ctx, ref).export_seed()),
  'SecretKey.sign_request': def(
    KEYS,
    (
      ctx,
      ref: Key,
      requestJson: string,
      body: Bytes,
      message: Bytes,
      publicPackage: Bytes | null,
      params: Bytes | null
    ) => key(ctx, ref).sign_request(requestJson, body, message, publicPackage, params)
  ),
  /** Zeroizes and frees the key; the reply is the acknowledgement `signer.destroy()` awaits. */
  'SecretKey.destroy': def(KEYS, ({ handles }, ref: Key) => {
    handles.get<Glue.SecretKey>(ref, 'SecretKey');
    handles.free(ref);
  }),

  sign_request_check: def(
    UNTRUSTED,
    (
      { glue },
      requestJson: string,
      body: Bytes,
      message: Bytes,
      publicPackage: Bytes | null,
      params: Bytes | null
    ) => glue.sign_request_check(requestJson, body, message, publicPackage, params)
  ),
  signing_message: def(UNTRUSTED, ({ glue }, tag: string, body: Bytes) =>
    glue.signing_message(tag, body)
  ),
  verify_signature: def(UNTRUSTED, ({ glue }, pk: Bytes, tag: string, body: Bytes, sig: Bytes) =>
    glue.verify_signature(pk, tag, body, sig)
  ),
  voter_id: def(UNTRUSTED, ({ glue }, pk: Bytes) => glue.voter_id(pk)),
  receipt_check: def(UNTRUSTED, ({ glue }, json: string) => glue.receipt_check(json)),

  decode_api_error: def(UNTRUSTED, ({ glue }, bytes: Bytes) => glue.decode_api_error(bytes)),
  decode_wardens: def(UNTRUSTED, ({ glue }, bytes: Bytes) => glue.decode_wardens(bytes)),
  decode_election_state: def(UNTRUSTED, ({ glue }, bytes: Bytes) =>
    glue.decode_election_state(bytes)
  ),
  decode_result: def(UNTRUSTED, ({ glue }, bytes: Bytes) => glue.decode_result(bytes)),
  decode_package_status: def(UNTRUSTED, ({ glue }, bytes: Bytes) =>
    glue.decode_package_status(bytes)
  ),

  verify_election: def(
    VERIFY,
    (
      { glue, progress },
      hubUrl: string,
      electionId: string,
      trustedListText: string,
      trustSource: string,
      checkBallotProofs: boolean,
      receiptHex: string | null,
      expectedParamsHex: string | null
    ) =>
      glue.verify_election(
        hubUrl,
        electionId,
        trustedListText,
        trustSource,
        checkBallotProofs,
        receiptHex,
        expectedParamsHex,
        progress
      )
  ),
  check_receipt: def(
    VERIFY,
    (
      { glue },
      hubUrl: string,
      electionId: string,
      pkgDigest: string,
      trustedListText: string,
      trustSource: string,
      expectedParamsHex: string
    ) =>
      glue.check_receipt(
        hubUrl,
        electionId,
        pkgDigest,
        trustedListText,
        trustSource,
        expectedParamsHex
      )
  ),
  verify_election_bytes: def(
    VERIFY,
    (
      { glue },
      transcript: Bytes,
      electionId: string,
      trustedListText: string,
      trustSource: string,
      checkBallotProofs: boolean,
      receiptHex: string | null,
      expectedParamsHex: string | null
    ) =>
      glue.verify_election_bytes(
        transcript,
        electionId,
        trustedListText,
        trustSource,
        checkBallotProofs,
        receiptHex,
        expectedParamsHex
      )
  ),
};

export type Ops = typeof OPS;
export type OpName = keyof Ops;
export type OpArgs<K extends OpName> = Ops[K] extends OpDef<infer A, unknown> ? A : never;
export type OpResult<K extends OpName> =
  Ops[K] extends OpDef<unknown[], infer R> ? Awaited<R> : never;
