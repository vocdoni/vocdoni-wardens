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
const trusted = (ctx: OpContext, ref: Trusted) =>
  ctx.handles.get<Glue.TrustedSet>(ref, 'TrustedSet');
const keySet = (ctx: OpContext, ref: HandleRef<'KeySet'>) =>
  ctx.handles.get<Glue.KeySet>(ref, 'KeySet');

/** A draft as plain data: `PreparedOut` is freed before the reply. */
export interface PreparedBytes {
  describe: string;
  params: Uint8Array;
  census: Uint8Array;
  policy: Uint8Array | null;
}

const preparedBytes = (out: Glue.PreparedOut): PreparedBytes => {
  try {
    return {
      describe: out.describe(),
      params: out.params(),
      census: out.census(),
      policy: out.policy() ?? null,
    };
  } finally {
    out.free();
  }
};

type KeySetRef = HandleRef<'KeySet'>;
type Pending = HandleRef<'PendingBallot'>;
const pending = (ctx: OpContext, ref: Pending) =>
  ctx.handles.get<Glue.PendingBallot>(ref, 'PendingBallot');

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
  decode_submit_response: def(UNTRUSTED, ({ glue }, bytes: Bytes) =>
    glue.decode_submit_response(bytes)
  ),
  decode_package_status: def(UNTRUSTED, ({ glue }, bytes: Bytes) =>
    glue.decode_package_status(bytes)
  ),

  // Organizer (SDK spec §4): drafts, the create, close and extend requests and their answers.
  election_prepare: def(
    UNTRUSTED,
    (ctx, config: string, pk: Bytes, wardens: Bytes | null, set: Trusted, now: bigint) =>
      preparedBytes(ctx.glue.election_prepare(config, pk, wardens, trusted(ctx, set), now))
  ),
  prepared_check: def(
    UNTRUSTED,
    (
      ctx,
      params: Bytes,
      census: Bytes,
      policy: Bytes | null,
      pk: Bytes,
      set: Trusted,
      now: bigint,
      expectedJson: string
    ) =>
      preparedBytes(
        ctx.glue.prepared_check(params, census, policy, pk, trusted(ctx, set), now, expectedJson)
      )
  ),
  election_open_params: def(UNTRUSTED, ({ glue }, info: Bytes, id: string, pk: Bytes) =>
    glue.election_open_params(info, id, pk)
  ),
  election_create_signing: def(UNTRUSTED, ({ glue }, params: Bytes) =>
    glue.election_create_signing(params)
  ),
  election_create_request: def(
    UNTRUSTED,
    (ctx, params: Bytes, census: Bytes, sig: Bytes, set: Trusted, now: bigint) =>
      ctx.glue.election_create_request(params, census, sig, trusted(ctx, set), now)
  ),
  election_create_response: def(UNTRUSTED, ({ glue }, bytes: Bytes, params: Bytes) =>
    glue.election_create_response(bytes, params)
  ),
  close_signing: def(UNTRUSTED, ({ glue }, id: string, issuedAt: bigint) =>
    glue.close_signing(id, issuedAt)
  ),
  close_request: def(UNTRUSTED, ({ glue }, id: string, issuedAt: bigint, sig: Bytes, pk: Bytes) =>
    glue.close_request(id, issuedAt, sig, pk)
  ),
  close_response: def(UNTRUSTED, ({ glue }, bytes: Bytes) => glue.close_response(bytes)),
  extend_signing: def(UNTRUSTED, ({ glue }, id: string, deadline: bigint) =>
    glue.extend_signing(id, deadline)
  ),
  extend_request: def(UNTRUSTED, ({ glue }, id: string, deadline: bigint, sig: Bytes, pk: Bytes) =>
    glue.extend_request(id, deadline, sig, pk)
  ),
  extend_response: def(UNTRUSTED, ({ glue }, bytes: Bytes) => glue.extend_response(bytes)),

  // Voter and CSP (SDK spec §5, §7): the key set, policy, ballot, submission and credentials.
  keyset_open: def(
    UNTRUSTED,
    (
      ctx,
      info: Bytes,
      id: string,
      set: Trusted,
      thetaRule: boolean,
      allowThetaOne: boolean,
      expectedParams: Bytes | null,
      expectedOrganizer: Bytes | null
    ) =>
      ctx.handles.add(
        'KeySet',
        ctx.glue.keyset_open(
          info,
          id,
          trusted(ctx, set),
          thetaRule,
          allowThetaOne,
          expectedParams,
          expectedOrganizer
        )
      )
  ),
  'KeySet.describe': def(UNTRUSTED, (ctx, ref: HandleRef<'KeySet'>) => keySet(ctx, ref).describe()),
  policy_open: def(UNTRUSTED, (ctx, bytes: Bytes, keys: HandleRef<'KeySet'>) =>
    ctx.handles.add('Policy', ctx.glue.policy_open(bytes, keySet(ctx, keys)))
  ),
  /** The policy as its bytes state it, bound to no key set; with `lanes`, their field sums. */
  policy_view: def(UNTRUSTED, ({ glue }, bytes: Bytes, lanes: BigUint64Array | null) =>
    glue.policy_view(bytes, lanes)
  ),
  'Policy.describe': def(UNTRUSTED, ({ handles }, ref: HandleRef<'Policy'>) =>
    handles.get<Glue.Policy>(ref, 'Policy').describe()
  ),
  'Policy.decode_tally': def(
    UNTRUSTED,
    ({ handles }, ref: HandleRef<'Policy'>, lanes: BigUint64Array) =>
      handles.get<Glue.Policy>(ref, 'Policy').decode_tally(lanes)
  ),
  census_weight: def(UNTRUSTED, (ctx, census: Bytes, keys: KeySetRef, voterId: string) =>
    ctx.glue.census_weight(census, keySet(ctx, keys), voterId)
  ),
  credential_open: def(UNTRUSTED, (ctx, credential: Bytes, keys: KeySetRef, voterPk: Bytes) =>
    ctx.glue.credential_open(credential, keySet(ctx, keys), voterPk)
  ),
  cast_at: def(UNTRUSTED, (ctx, keys: KeySetRef, now: bigint, min: bigint | null) =>
    ctx.glue.cast_at(keySet(ctx, keys), now, min)
  ),
  ballot_prepare: def(
    UNTRUSTED,
    (
      ctx,
      keys: KeySetRef,
      voterPk: Bytes,
      votes: BigUint64Array,
      weight: bigint,
      castAt: bigint,
      credential: Bytes | null
    ) =>
      ctx.handles.add(
        'PendingBallot',
        ctx.glue.ballot_prepare(keySet(ctx, keys), voterPk, votes, weight, castAt, credential)
      )
  ),
  ballot_prepare_verified: def(
    UNTRUSTED,
    (
      ctx,
      keys: KeySetRef,
      policy: HandleRef<'Policy'>,
      voterPk: Bytes,
      votes: BigUint64Array,
      weight: bigint,
      castAt: bigint,
      credential: Bytes | null
    ) =>
      ctx.handles.add(
        'PendingBallot',
        ctx.glue.ballot_prepare_verified(
          keySet(ctx, keys),
          ctx.handles.get<Glue.Policy>(policy, 'Policy'),
          voterPk,
          votes,
          weight,
          castAt,
          credential
        )
      )
  ),
  'PendingBallot.signing': def(UNTRUSTED, (ctx, ballot: Pending) => pending(ctx, ballot).signing()),
  'PendingBallot.public_package': def(UNTRUSTED, (ctx, ballot: Pending) =>
    pending(ctx, ballot).public_package()
  ),
  'PendingBallot.finish': def(UNTRUSTED, (ctx, ballot: Pending, sig: Bytes) =>
    pending(ctx, ballot).finish(sig)
  ),
  envelope_describe: def(UNTRUSTED, (ctx, envelope: Bytes, keys: KeySetRef) =>
    ctx.glue.envelope_describe(envelope, keySet(ctx, keys))
  ),
  submit_request: def(UNTRUSTED, ({ glue }, electionId: string, envelope: Bytes) =>
    glue.submit_request(electionId, envelope)
  ),
  batch_certified: def(
    UNTRUSTED,
    (ctx, keys: KeySetRef, batch: Bytes, pkgDigest: string, set: Trusted) =>
      ctx.glue.batch_certified(keySet(ctx, keys), batch, pkgDigest, trusted(ctx, set))
  ),
  credential_signing: def(
    UNTRUSTED,
    ({ glue }, electionId: string, voterId: string, weight: bigint) =>
      glue.credential_signing(electionId, voterId, weight)
  ),
  credential_assemble: def(
    UNTRUSTED,
    ({ glue }, electionId: string, voterId: string, weight: bigint, sig: Bytes, cspPk: Bytes) =>
      glue.credential_assemble(electionId, voterId, weight, sig, cspPk)
  ),
  credential_verify: def(
    UNTRUSTED,
    ({ glue }, credential: Bytes, cspPk: Bytes, electionId: string, voterId: string) =>
      glue.credential_verify(credential, cspPk, electionId, voterId)
  ),

  // Descriptions, ballots by question, verification codes, gate invitations (wasm metadata.rs).
  metadata_build: def(UNTRUSTED, ({ glue }, draftJson: string) => glue.metadata_build(draftJson)),
  metadata_open: def(UNTRUSTED, ({ glue }, doc: Bytes, params: Bytes, id: string) =>
    glue.metadata_open(doc, params, id)
  ),
  metadata_layout: def(UNTRUSTED, ({ glue }, doc: Bytes) => glue.metadata_layout(doc)),
  metadata_nonce_hex: def(UNTRUSTED, ({ glue }, doc: Bytes) => glue.metadata_nonce_hex(doc)),
  ballot_encode: def(UNTRUSTED, ({ glue }, doc: Bytes, answersJson: string) =>
    glue.ballot_encode(doc, answersJson)
  ),
  tally_decode: def(
    UNTRUSTED,
    ({ glue }, doc: Bytes, params: Bytes, tally: BigUint64Array, counted: bigint) =>
      glue.tally_decode(doc, params, tally, counted)
  ),
  params_digest: def(UNTRUSTED, ({ glue }, params: Bytes) => glue.params_digest(params)),
  receipt_code_encode: def(UNTRUSTED, ({ glue }, pkgDigest: string, params: Bytes) =>
    glue.receipt_code_encode(pkgDigest, params)
  ),
  receipt_code_decode: def(UNTRUSTED, ({ glue }, code: string) => glue.receipt_code_decode(code)),
  receipt_code_resolve: def(UNTRUSTED, ({ glue }, code: string, info: Bytes) =>
    glue.receipt_code_resolve(code, info)
  ),
  gate_invitations_signing: def(UNTRUSTED, ({ glue }, id: string, invitationsJson: string) =>
    glue.gate_invitations_signing(id, invitationsJson)
  ),
  group_open: def(
    UNTRUSTED,
    ({ glue }, objects: Bytes, groupId: string, manifestDigest: string, loopbackHttp: boolean) =>
      glue.group_open(objects, groupId, manifestDigest, loopbackHttp)
  ),
  group_manifest_check: def(UNTRUSTED, ({ glue }, canonical: Bytes, loopbackHttp: boolean) =>
    glue.group_manifest_check(canonical, loopbackHttp)
  ),
  group_shard_of: def(
    UNTRUSTED,
    ({ glue }, organizerPk: string, groupNonce: string, voterId: string, shards: number) =>
      glue.group_shard_of(organizerPk, groupNonce, voterId, shards)
  ),
  group_amend_decode: def(UNTRUSTED, ({ glue }, canonical: Bytes, loopbackHttp: boolean) =>
    glue.group_amend_decode(canonical, loopbackHttp)
  ),
  group_transcript_hex: def(UNTRUSTED, ({ glue }, manifestDigest: string, recordsJson: string) =>
    glue.group_transcript_hex(manifestDigest, recordsJson)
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
  verify_group: def(
    VERIFY,
    (
      { glue },
      hubUrl: string,
      groupId: string,
      manifestDigest: string,
      trustedListText: string,
      checkBallotProofs: boolean,
      parallel: number,
      observationsJson: string | null,
      loopbackHttp: boolean,
      allowedHubsJson: string | null
    ) =>
      glue.verify_group(
        hubUrl,
        groupId,
        manifestDigest,
        trustedListText,
        checkBallotProofs,
        parallel,
        observationsJson,
        loopbackHttp,
        allowedHubsJson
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
