import type { ElectionState, FailureKind } from '../api/types';
import { readClock, type CallOptions, type Logger, type WaitOptions } from '../config';
import {
  ElectionFailedError,
  ElectionSubmissionError,
  HubApiError,
  HubDecodeError,
  HubError,
  HubHttpError,
  InvalidInputError,
  SignerError,
  VerificationError,
  WaitTimeoutError,
  WardensError,
  hasHubErrorCode,
} from '../errors';
import { sleep as realSleep, type Sleep } from '../hub/http';
import { randomJitter, withRetry, type Jitter } from '../hub/retry';
import { MAX_POLICY_BYTES, type HubTransport } from '../hub/transport';
import { requireSafeUint, toBigUint64Array, toUnixSeconds } from '../integers';
import { PUBLIC_KEY_BYTES } from '../keys/serialize';
import { runtimeOption } from '../keys/signRequest';
import type { SignPurpose, SignRequest, WardensSigner } from '../keys/types';
import type { OpArgs, OpName, OpResult } from '../runtime/ops';
import type { WardensRuntime } from '../runtime/types';
import type { Lease, WorkChannel } from '../runtime/work';
import { trustFor, type TrustedCall } from '../trust/rules';
import type { Hex, UnixSeconds } from '../types';
import { bytesToHex, hexToBytes, normalizeId } from '../utils/hex';
import type { MetadataLayout } from '../metadata';
import type { Report, VerifyOptions } from '../verifier/types';
import {
  configToJson,
  expectedJson,
  paramsFromJson,
  parsePreparedShape,
  preparedOf,
  type ParamsJson,
  type PreparedJson,
} from './convert';
import type {
  CreateOptions,
  CreateStage,
  CreatedElection,
  ElectionConfig,
  ElectionResultInfo,
  ElectionStateInfo,
  GateInvitation,
  OrganizerService,
  PreparedElection,
  ReadyElection,
  WaitForReadyOptions,
  WaitForResultOptions,
} from './types';

/** What the organizer needs of its SDK; the facade supplies it. */
export interface OrganizerContext {
  /** Throws `NotInitializedError` before `init()`. */
  requireInit(call: string): void;
  /** The configured trusted-wardens list. */
  trustedWardens(): string | undefined;
  signer(): WardensSigner | undefined;
  clock: () => UnixSeconds;
  logger: Logger;
  transport(): HubTransport;
  work(): WorkChannel;
  /** The create, close and extend retries. */
  retry: { attempts: number; backoffMs: number };
  verifyElection(electionId: Hex, options: VerifyOptions): Promise<Report>;
  /** Test seams: the waits, the retry jitter and the milliseconds wait deadlines count. */
  sleep?: Sleep;
  jitter?: Jitter;
  now?: () => number;
}

export const DEFAULT_POLICY_TIMEOUT_MS = 30_000;
export const DEFAULT_WARDEN_POLICY_DELAY_MS = 10_000;
export const POLICY_POLL_MS = 1_000;
export const READY_TIMEOUT_MS = 120_000;
export const READY_POLL_MS = 1_000;
export const RESULT_TIMEOUT_MS = 300_000;
export const RESULT_POLL_MS = 2_000;
export const WATCH_POLL_MS = 1_000;

interface SigningJson {
  purpose: SignPurpose;
  electionId: string;
  tag: string;
  body: string;
  message: string;
}
interface StateJson {
  state: ElectionState;
  failure: FailureKind | null;
  hasKeySet?: boolean;
}
interface KeySetJson {
  electionId: string;
  paramsHex: string;
  params: ParamsJson;
  verified: boolean;
  keySetDigest: string;
}
interface ResultJson {
  state: ElectionState;
  failure: FailureKind | null;
  tally: string[] | null;
  consistency: 'consistent' | 'noCrossCheck' | null;
  partialIndices: number[];
  abstainIndices: number[];
}

/** States a landed close has reached. */
const CLOSED: ReadonlySet<ElectionState> = new Set(['closing', 'tallying', 'finished', 'failed']);
const TERMINAL: ReadonlySet<ElectionState> = new Set(['finished', 'failed']);

const electionRoute = (id: Hex) => `/v1/elections/${id}`;

/** Rejects with the signal's reason when it aborts first; `promise` itself runs on. */
const abortable = <T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> => {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      value => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      }
    );
  });
};

const notFound = (err: unknown) =>
  hasHubErrorCode(err, 'NotFound') || (err instanceof HubHttpError && err.status === 404);

// A poll survives what may pass: an unreachable hub, a busy one, a proxy's 502-504.
const transient = (err: unknown) => err instanceof HubError && err.retryable;

const sameBytes = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((x, i) => x === b[i]);

const option = (value: unknown, what: string, fallback: number): number =>
  value === undefined ? fallback : requireSafeUint(value, what);

const hookOption = <F>(value: F | undefined, what: string): F | undefined => {
  if (value !== undefined && typeof value !== 'function') {
    throw new InvalidInputError('options', `${what} must be a function`);
  }
  return value;
};

/** The organizer service of SDK spec §4: drafts, creation, waits, close, extend and results. */
export class Organizer implements OrganizerService {
  /** Params of the elections this instance created: close, extend and the waits pin them. */
  private readonly created = new Map<Hex, { paramsHex: Hex; start: bigint }>();

  constructor(private readonly ctx: OrganizerContext) {}

  /**
   * Draws the nonce and derives the election id, the census and, for a verified ballot, the
   * policy, then validates them against the trusted list and the clock. Sends nothing.
   */
  async prepareElection(
    config: ElectionConfig,
    options: CallOptions = {}
  ): Promise<PreparedElection> {
    this.ctx.requireInit('prepareElection');
    const list = this.list('prepareElection');
    const configJson = configToJson(config);
    const { signal } = options;
    signal?.throwIfAborted();
    const { publicKey } = await this.organizerKey(signal);
    const wardens =
      config.committee === undefined
        ? await this.ctx.transport().get('/v1/wardens', { signal })
        : null;
    const now = BigInt(readClock(this.ctx.clock));
    const out = await this.op(async lease => {
      const set = await lease.call('trusted_parse', [list]);
      return lease.call('election_prepare', [configJson, publicKey, wardens, set, now], {
        route: '/v1/wardens',
      });
    }, signal);
    const prepared = preparedOf(JSON.parse(out.describe) as PreparedJson, out.census, out.policy);
    this.ctx.logger.debug('election prepared', { electionId: prepared.electionId });
    return prepared;
  }

  /**
   * Snapshots and validates `prepared`, installs and waits for its policy, signs and POSTs it.
   * A failure after the first POST is an `ElectionSubmissionError` with the id and the params.
   */
  async submitElection(
    prepared: PreparedElection,
    options: Omit<CreateOptions, 'onPrepared'> = {}
  ): Promise<CreatedElection> {
    this.ctx.requireInit('submitElection');
    const list = this.list('submitElection');
    const settings = {
      policyTimeoutMs: option(
        options.policyTimeoutMs,
        'policyTimeoutMs',
        DEFAULT_POLICY_TIMEOUT_MS
      ),
      wardenPolicyDelayMs: option(
        options.wardenPolicyDelayMs,
        'wardenPolicyDelayMs',
        DEFAULT_WARDEN_POLICY_DELAY_MS
      ),
      installPolicy: hookOption(options.installPolicy, 'installPolicy'),
      onProgress: hookOption(options.onProgress, 'onProgress'),
    };
    const { signal } = options;
    signal?.throwIfAborted();
    const { signer, publicKey } = await this.organizerKey(signal);
    const snap = await this.snapshot(prepared, list, publicKey, signal);
    const id = snap.prepared.electionId;
    const stage = (s: CreateStage) => this.progress(settings.onProgress, s, id);

    const { policy } = snap.prepared;
    if (policy) {
      if (settings.installPolicy) {
        stage('policy-install');
        await abortable(
          settings.installPolicy({ ...policy, bytes: new Uint8Array(policy.bytes) }),
          signal
        );
      }
      stage('policy-wait');
      await this.awaitPolicy(id, policy.bytes, settings.policyTimeoutMs, signal);
      // Wardens have no policy route: one without the file refuses the key ceremony.
      stage('warden-delay');
      await this.sleep(settings.wardenPolicyDelayMs, signal);
    }

    stage('signing');
    const signing = await this.call('election_create_signing', [snap.params], signal);
    const sig = await this.sign(signer, signing, signal);
    const now = BigInt(readClock(this.ctx.clock));
    const body = await this.op(async lease => {
      const set = await lease.call('trusted_parse', [list]);
      return lease.call('election_create_request', [
        snap.params,
        snap.prepared.census,
        sig,
        set,
        now,
      ]);
    }, signal);
    stage('submitting');
    return this.sendCreate(snap.prepared, snap.params, body, publicKey, signal);
  }

  /** `prepareElection`, `onPrepared` (awaited: a throw aborts), then `submitElection`. */
  async createElection(
    config: ElectionConfig,
    options: CreateOptions = {}
  ): Promise<CreatedElection> {
    const { onPrepared, ...rest } = options;
    const { signal } = options;
    hookOption(onPrepared, 'onPrepared');
    let doc: { bytes: string; nonce: string; layout: MetadataLayout } | undefined;
    if (config.metadata !== undefined) {
      doc = JSON.parse(
        await this.call('metadata_build', [JSON.stringify(config.metadata)], signal)
      ) as { bytes: string; nonce: string; layout: MetadataLayout };
      const { numFields, maxValue } = doc.layout;
      config = {
        ...config,
        organizerNonce: doc.nonce,
        ballot: config.ballot ?? { type: 'stock', numFields, maxValue },
      };
    }
    const prepared = await this.prepareElection(config, { signal });
    const bytes = doc && hexToBytes(doc.bytes);
    // Access mode, eligibility and the ballot are checked against the params before any POST.
    if (bytes)
      await this.call(
        'metadata_open',
        [bytes, hexToBytes(prepared.paramsHex), prepared.electionId],
        signal
      );
    if (onPrepared) await abortable(Promise.resolve(onPrepared(prepared)), signal);
    const created = await this.submitElection(prepared, rest);
    if (!bytes) return created;
    const uploaded = await this.postMetadata(created.electionId, bytes, signal);
    return { ...created, metadata: bytes, metadataUploaded: uploaded };
  }

  // 404 (the hub has not stored the election yet) and 5xx are tried 3 more times: a missing
  // description leaves the election unnamed, never wrong, so the create still succeeds.
  private async postMetadata(id: Hex, bytes: Uint8Array, signal?: AbortSignal): Promise<boolean> {
    for (let attempt = 0; ; attempt++) {
      try {
        await this.ctx.transport().post(`${electionRoute(id)}/metadata`, bytes, {
          signal,
          contentType: 'application/json',
        });
        return true;
      } catch (err) {
        if (signal?.aborted) throw signal.reason;
        const status = err instanceof HubHttpError || err instanceof HubApiError ? err.status : 0;
        if (attempt >= 3 || !(notFound(err) || status >= 500 || transient(err))) {
          this.ctx.logger.warn('metadata not uploaded', { electionId: id, attempt });
          return false;
        }
        await this.sleep(500 * 2 ** attempt, signal);
      }
    }
  }

  /**
   * Uploads `bytes` as the election's description again, after `metadataUploaded: false`. They
   * are checked against the params the hub serves under the organizer's signature first; a
   * mismatch throws `VerificationError` `metadata_mismatch` and nothing is sent.
   */
  async uploadMetadata(
    electionId: Hex,
    bytes: Uint8Array,
    options: CallOptions = {}
  ): Promise<boolean> {
    this.ctx.requireInit('uploadMetadata');
    const id = normalizeId(electionId, 'election id');
    const { signal } = options;
    const { publicKey } = await this.organizerKey(signal);
    const route = electionRoute(id);
    const info = await this.ctx.transport().get(route, { signal });
    const opened = JSON.parse(
      await this.call('election_open_params', [info, id, publicKey], signal, route)
    ) as { paramsHex: string };
    await this.call('metadata_open', [bytes, hexToBytes(opened.paramsHex), id], signal);
    return this.postMetadata(id, bytes, signal);
  }

  async signGateInvitations(
    electionId: Hex,
    invitations: readonly GateInvitation[],
    options: CallOptions = {}
  ): Promise<Uint8Array> {
    this.ctx.requireInit('signGateInvitations');
    const id = normalizeId(electionId, 'election id');
    const { signal } = options;
    const { signer } = await this.organizerKey(signal);
    const list = invitations.map(({ email, seed }) => ({
      email,
      seed: typeof seed === 'string' ? normalizeId(seed, 'seed') : bytesToHex(seed),
    }));
    const signing = await this.call('gate_invitations_signing', [id, JSON.stringify(list)], signal);
    return this.sign(signer, signing, signal);
  }

  /** Yields the election's state as the hub states it, at each change, until it is terminal. */
  async *watchElection(
    electionId: Hex,
    options: WaitOptions = {}
  ): AsyncGenerator<ElectionStateInfo> {
    this.ctx.requireInit('watchElection');
    this.trust('watchElection');
    const id = normalizeId(electionId, 'election id');
    const timeoutMs =
      options.timeoutMs === undefined ? undefined : requireSafeUint(options.timeoutMs, 'timeoutMs');
    const pollMs = option(options.pollIntervalMs, 'pollIntervalMs', WATCH_POLL_MS);
    const { signal } = options;
    const started = this.now();
    let last: string | undefined;
    for (;;) {
      signal?.throwIfAborted();
      let info: ElectionStateInfo | undefined;
      try {
        info = await this.readState(id, signal);
      } catch (err) {
        if (signal?.aborted) throw signal.reason;
        if (!transient(err)) throw err;
      }
      if (info && `${info.state}/${info.failure}` !== last) {
        last = `${info.state}/${info.failure}`;
        yield info;
        if (TERMINAL.has(info.state)) return;
      }
      const waited = this.now() - started;
      if (timeoutMs !== undefined && waited >= timeoutMs) {
        throw new WaitTimeoutError('election state', waited);
      }
      await this.sleep(
        timeoutMs === undefined ? pollMs : Math.min(pollMs, timeoutMs - waited),
        signal
      );
    }
  }

  /**
   * Polls until the election has a key set, then opens it against the trusted list and the
   * organizer's signature; its params must be `expectedParamsHex`, or those this SDK created.
   */
  async waitForReady(electionId: Hex, options: WaitForReadyOptions = {}): Promise<ReadyElection> {
    this.ctx.requireInit('waitForReady');
    const list = this.list('waitForReady');
    const id = normalizeId(electionId, 'election id');
    const timeoutMs = option(options.timeoutMs, 'timeoutMs', READY_TIMEOUT_MS);
    const pollMs = option(options.pollIntervalMs, 'pollIntervalMs', READY_POLL_MS);
    const pinHex = options.expectedParamsHex ?? this.created.get(id)?.paramsHex;
    const pin = pinHex === undefined ? null : hexToBytes(pinHex, 'expectedParamsHex');
    const { signal } = options;
    const route = electionRoute(id);
    return this.poll('key set', timeoutMs, pollMs, signal, async () => {
      const info = await this.ctx.transport().get(route, { signal });
      const state = JSON.parse(
        await this.call('decode_election_state', [info], signal, route)
      ) as StateJson;
      if (state.state === 'failed') throw new ElectionFailedError(state.failure ?? 'inconsistent');
      if (!state.hasKeySet) return undefined;
      const described = await this.op(async lease => {
        const set = await lease.call('trusted_parse', [list]);
        const keys = await lease.call('keyset_open', [info, id, set, false, false, pin, null], {
          route,
        });
        return lease.call('KeySet.describe', [keys]);
      }, signal);
      const k = JSON.parse(described) as KeySetJson;
      return {
        electionId: k.electionId,
        params: paramsFromJson(k.params),
        paramsHex: k.paramsHex,
        keySetDigest: k.keySetDigest,
      };
    });
  }

  /**
   * Signs `election_id || clock` and POSTs the close. A close signed before `start` is refused
   * for good, so it is never signed. After a lost answer the state tells whether it landed.
   */
  async closeElection(electionId: Hex, options: CallOptions = {}): Promise<ElectionStateInfo> {
    this.ctx.requireInit('closeElection');
    this.trust('closeElection');
    const id = normalizeId(electionId, 'election id');
    const { signal } = options;
    signal?.throwIfAborted();
    const { signer, publicKey } = await this.organizerKey(signal);
    const start = await this.startOf(id, publicKey, signal);
    const issuedAt = BigInt(readClock(this.ctx.clock));
    if (issuedAt < start) {
      throw new InvalidInputError(
        'before_start',
        'the election has not started: a close signed before its start is refused for good'
      );
    }
    const signing = await this.call('close_signing', [id, issuedAt], signal);
    const sig = await this.sign(signer, signing, signal);
    const body = await this.call('close_request', [id, issuedAt, sig, publicKey], signal);
    const route = `${electionRoute(id)}/close`;
    let lost = false;
    const state = await this.retried(async () => {
      if (lost) {
        const now = await this.readState(id, signal);
        if (CLOSED.has(now.state)) return now;
      }
      let answer: Uint8Array;
      try {
        answer = await this.ctx.transport().post(route, body, { signal });
      } catch (err) {
        lost ||= !(err instanceof HubApiError);
        throw err;
      }
      const r = JSON.parse(await this.call('close_response', [answer], signal, route)) as StateJson;
      return { electionId: id, state: r.state, failure: r.failure, trust: 'hub' as const };
    }, signal);
    this.ctx.logger.info('election closed', { electionId: id, state: state.state });
    return state;
  }

  /**
   * Signs and POSTs a new tally deadline. After a lost answer it is sent once more, and a
   * refusal of that one carries the lost attempt's error as its `cause`.
   */
  async extendTallyDeadline(
    electionId: Hex,
    tallyDeadline: Date | UnixSeconds,
    options: CallOptions = {}
  ): Promise<{ tallyDeadline: UnixSeconds }> {
    this.ctx.requireInit('extendTallyDeadline');
    this.trust('extendTallyDeadline');
    const id = normalizeId(electionId, 'election id');
    const deadline = BigInt(toUnixSeconds(tallyDeadline, 'tallyDeadline'));
    const { signal } = options;
    signal?.throwIfAborted();
    const { signer, publicKey } = await this.organizerKey(signal);
    await this.startOf(id, publicKey, signal);
    const signing = await this.call('extend_signing', [id, deadline], signal);
    const sig = await this.sign(signer, signing, signal);
    const body = await this.call('extend_request', [id, deadline, sig, publicKey], signal);
    const route = `${electionRoute(id)}/extend`;
    let lost: { err: unknown } | undefined;
    let answer: Uint8Array;
    try {
      answer = await this.retried(async () => {
        try {
          return await this.ctx.transport().post(route, body, { signal });
        } catch (err) {
          if (!(err instanceof HubApiError)) lost ??= { err };
          throw err;
        }
      }, signal);
    } catch (err) {
      if (lost && err instanceof HubApiError && err.cause === undefined) {
        Object.defineProperty(err, 'cause', {
          value: lost.err,
          configurable: true,
          writable: true,
        });
      }
      throw err;
    }
    const r = JSON.parse(await this.call('extend_response', [answer], signal, route)) as {
      tallyDeadline: string;
    };
    const set = BigInt(r.tallyDeadline);
    if (set > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new HubDecodeError(route, 'a tally deadline beyond 2^53 - 1');
    }
    return { tallyDeadline: Number(set) };
  }

  /**
   * Polls the result until the election is terminal. Its tally is the hub's statement unless
   * `verify` runs `verifyElection` and the verified tally equals it.
   */
  async waitForResult(
    electionId: Hex,
    options: WaitForResultOptions = {}
  ): Promise<ElectionResultInfo> {
    this.ctx.requireInit('waitForResult');
    const { verify, signal } = options;
    const verifyOptions: VerifyOptions | undefined =
      verify === undefined || verify === false ? undefined : verify === true ? {} : { ...verify };
    const list = this.ctx.trustedWardens();
    trustFor('waitForResult', list !== undefined, {
      verify: verifyOptions !== undefined,
      selfConsistency: verifyOptions?.selfConsistency,
    });
    const id = normalizeId(electionId, 'election id');
    const timeoutMs = option(options.timeoutMs, 'timeoutMs', RESULT_TIMEOUT_MS);
    const pollMs = option(options.pollIntervalMs, 'pollIntervalMs', RESULT_POLL_MS);
    const route = `${electionRoute(id)}/result`;
    const r = await this.poll('election result', timeoutMs, pollMs, signal, async () => {
      const bytes = await this.ctx.transport().get(route, { signal });
      const result = JSON.parse(
        await this.call('decode_result', [bytes], signal, route)
      ) as ResultJson;
      return TERMINAL.has(result.state) ? result : undefined;
    });

    const fieldTally =
      list !== undefined && r.tally ? await this.fieldTally(id, list, r.tally, signal) : null;
    let report: Report | null = null;
    let trust: 'hub' | 'verified' = 'hub';
    if (verifyOptions) {
      report = await this.ctx.verifyElection(id, {
        ...verifyOptions,
        signal: verifyOptions.signal ?? signal,
      });
      const same =
        report.tally !== null &&
        r.tally !== null &&
        report.tally.length === r.tally.length &&
        report.tally.every((v, i) => v === r.tally?.[i]);
      // A self-consistency run is never a verification (parent spec §4). Both tallies are per
      // field for stock elections and per lane for verified ones, so they compare as they stand.
      if (report.verdict === 'verified' && report.trustSource !== 'hub' && same) trust = 'verified';
    }
    return {
      electionId: id,
      state: r.state as 'finished' | 'failed',
      failure: r.failure,
      tally: r.tally?.map(v => BigInt(v)) ?? null,
      fieldTally,
      consistency: r.consistency,
      partials: [...r.partialIndices],
      abstains: [...r.abstainIndices],
      trust,
      report,
    };
  }

  private trust(call: TrustedCall) {
    trustFor(call, this.ctx.trustedWardens() !== undefined);
  }

  private list(call: TrustedCall): string {
    this.trust(call);
    return this.ctx.trustedWardens() as string;
  }

  private now(): number {
    return (this.ctx.now ?? Date.now)();
  }

  private sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return (this.ctx.sleep ?? realSleep)(ms, signal);
  }

  private op<T>(run: (lease: Lease) => Promise<T>, signal?: AbortSignal): Promise<T> {
    return this.ctx.work().operation(run, { signal });
  }

  private call<K extends OpName>(
    op: K,
    args: OpArgs<K>,
    signal?: AbortSignal,
    route?: string
  ): Promise<OpResult<K>> {
    return this.op(lease => lease.call(op, args, route ? { route } : undefined), signal);
  }

  private retried<T>(attempt: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    return withRetry(attempt, {
      ...this.ctx.retry,
      signal,
      sleep: this.ctx.sleep,
      jitter: this.ctx.jitter ?? randomJitter,
    });
  }

  private progress(
    callback: ((stage: CreateStage) => void) | undefined,
    stage: CreateStage,
    id: Hex
  ) {
    this.ctx.logger.debug('create election', { electionId: id, stage });
    try {
      callback?.(stage);
    } catch {
      this.ctx.logger.warn('onProgress threw; ignored', { stage });
    }
  }

  private async organizerKey(
    signal?: AbortSignal
  ): Promise<{ signer: WardensSigner; publicKey: Uint8Array }> {
    const signer = this.ctx.signer();
    if (!signer)
      throw new SignerError('missing', 'this call signs as the organizer: configure a signer');
    let publicKey: unknown;
    try {
      publicKey = await abortable(signer.getPublicKey(), signal);
    } catch (err) {
      if (signal?.aborted) throw signal.reason;
      if (err instanceof WardensError) throw err;
      throw new SignerError('rejected', 'the signer did not give its public key', { cause: err });
    }
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_BYTES) {
      throw new SignerError(
        'bad_public_key',
        `the signer's public key is not ${PUBLIC_KEY_BYTES} bytes`
      );
    }
    return { signer, publicKey: new Uint8Array(publicKey) };
  }

  // The signature is checked by the request builder that takes it, before any request.
  private async sign(signer: WardensSigner, signing: string, signal?: AbortSignal) {
    const s = JSON.parse(signing) as SigningJson;
    const request = {
      purpose: s.purpose,
      electionId: s.electionId,
      tag: s.tag,
      body: hexToBytes(s.body),
      message: hexToBytes(s.message),
    } as SignRequest;
    let sig: unknown;
    try {
      sig = await abortable(signer.sign(request), signal);
    } catch (err) {
      if (signal?.aborted) throw signal.reason;
      if (err instanceof WardensError) throw err;
      throw new SignerError('rejected', 'the signer refused the request', { cause: err });
    }
    if (!(sig instanceof Uint8Array)) {
      throw new SignerError('bad_signature', 'the signer did not return a signature');
    }
    return new Uint8Array(sig);
  }

  /**
   * SDK spec §4 step 0: copies the authoritative bytes, re-derives every other field in WASM
   * and refuses a draft that differs (`prepared_mismatch`) or fails the checks.
   */
  private async snapshot(
    prepared: PreparedElection,
    list: string,
    publicKey: Uint8Array,
    signal?: AbortSignal
  ): Promise<{ prepared: PreparedElection; params: Uint8Array }> {
    const bad = (message: string) => new InvalidInputError('prepared', message);
    if (typeof prepared !== 'object' || prepared === null)
      throw bad('a prepared election is an object');
    const { paramsHex, census, policy } = prepared;
    if (typeof paramsHex !== 'string') throw bad('paramsHex must be hex');
    if (!(census instanceof Uint8Array)) throw bad('census must be bytes');
    if (policy !== null && !(typeof policy === 'object' && policy?.bytes instanceof Uint8Array)) {
      throw bad('policy must be null or carry its bytes');
    }
    const expected = expectedJson(prepared);
    const params = hexToBytes(paramsHex, 'paramsHex');
    const censusCopy = new Uint8Array(census);
    const policyCopy = policy ? new Uint8Array(policy.bytes) : null;
    const now = BigInt(readClock(this.ctx.clock));
    const out = await this.op(async lease => {
      const set = await lease.call('trusted_parse', [list]);
      return lease.call('prepared_check', [
        params,
        censusCopy,
        policyCopy,
        publicKey,
        set,
        now,
        expected,
      ]);
    }, signal);
    return {
      prepared: preparedOf(JSON.parse(out.describe) as PreparedJson, out.census, out.policy),
      params: out.params,
    };
  }

  private async awaitPolicy(id: Hex, bytes: Uint8Array, timeoutMs: number, signal?: AbortSignal) {
    const route = `${electionRoute(id)}/policy`;
    const started = this.now();
    for (;;) {
      try {
        const served = await this.ctx
          .transport()
          .get(route, { signal, maxBytes: MAX_POLICY_BYTES });
        if (!sameBytes(served, bytes)) {
          throw new VerificationError('policy_mismatch', 'the hub serves other policy bytes');
        }
        return;
      } catch (err) {
        if (signal?.aborted) throw signal.reason;
        if (!notFound(err) && !transient(err)) throw err;
      }
      const waited = this.now() - started;
      if (waited >= timeoutMs) throw new WaitTimeoutError('policy', waited);
      await this.sleep(Math.min(POLICY_POLL_MS, timeoutMs - waited), signal);
    }
  }

  private async sendCreate(
    prepared: PreparedElection,
    params: Uint8Array,
    body: Uint8Array,
    publicKey: Uint8Array,
    signal?: AbortSignal
  ): Promise<CreatedElection> {
    const { electionId, paramsHex } = prepared;
    const route = '/v1/elections';
    const fail = (outcome: 'not_submitted' | 'unknown', cause: unknown) =>
      new ElectionSubmissionError({ electionId, paramsHex, outcome, cause });
    let sent = 0;
    let ambiguous = false;
    let answer: Uint8Array;
    try {
      answer = await this.retried(async () => {
        sent++;
        try {
          return await this.ctx.transport().post(route, body, { signal });
        } catch (err) {
          // Only the hub's own refusal says the election was not created by this attempt.
          if (!(err instanceof HubApiError)) ambiguous = true;
          throw err;
        }
      }, signal);
    } catch (err) {
      if (signal?.aborted) throw fail('unknown', signal.reason);
      if (sent > 1 && hasHubErrorCode(err, 'ElectionExists')) {
        return this.reconcile(prepared, publicKey, fail, signal);
      }
      throw fail(ambiguous ? 'unknown' : 'not_submitted', err);
    }
    let state: ElectionState;
    try {
      const created = JSON.parse(
        await this.call('election_create_response', [answer, params], signal, route)
      ) as StateJson;
      state = created.state;
    } catch (err) {
      throw fail('unknown', signal?.aborted ? signal.reason : err);
    }
    return this.remember(prepared, state);
  }

  // An `ElectionExists` after a resend: success only if the hub holds exactly these params.
  private async reconcile(
    prepared: PreparedElection,
    publicKey: Uint8Array,
    fail: (outcome: 'not_submitted' | 'unknown', cause: unknown) => ElectionSubmissionError,
    signal?: AbortSignal
  ): Promise<CreatedElection> {
    const id = prepared.electionId;
    const route = electionRoute(id);
    let opened: { paramsHex: string };
    let state: StateJson;
    try {
      const info = await this.ctx.transport().get(route, { signal });
      opened = JSON.parse(
        await this.call('election_open_params', [info, id, publicKey], signal, route)
      ) as { paramsHex: string };
      state = JSON.parse(
        await this.call('decode_election_state', [info], signal, route)
      ) as StateJson;
    } catch (err) {
      throw fail('unknown', signal?.aborted ? signal.reason : err);
    }
    if (opened.paramsHex !== prepared.paramsHex) {
      throw fail(
        'not_submitted',
        new VerificationError('params_mismatch', 'the hub holds other params under this id')
      );
    }
    return this.remember(prepared, state.state);
  }

  private remember(prepared: PreparedElection, state: ElectionState): CreatedElection {
    const { electionId, paramsHex, params } = prepared;
    this.created.set(electionId, { paramsHex, start: params.start });
    this.ctx.logger.info('election created', { electionId, state });
    return { electionId, params, paramsHex, state };
  }

  private async readState(id: Hex, signal?: AbortSignal): Promise<ElectionStateInfo> {
    const route = electionRoute(id);
    const info = await this.ctx.transport().get(route, { signal });
    const s = JSON.parse(
      await this.call('decode_election_state', [info], signal, route)
    ) as StateJson;
    return { electionId: id, state: s.state, failure: s.failure, trust: 'hub' };
  }

  /**
   * `start` of an election whose organizer is `publicKey`: from memory, or from params the
   * hub serves under the organizer's signature (no key set or trusted list needed).
   */
  private async startOf(id: Hex, publicKey: Uint8Array, signal?: AbortSignal): Promise<bigint> {
    const known = this.created.get(id);
    if (known) return known.start;
    const route = electionRoute(id);
    const info = await this.ctx.transport().get(route, { signal });
    const opened = JSON.parse(
      await this.call('election_open_params', [info, id, publicKey], signal, route)
    ) as { params: ParamsJson };
    return BigInt(opened.params.start);
  }

  private async poll<T>(
    what: string,
    timeoutMs: number,
    intervalMs: number,
    signal: AbortSignal | undefined,
    step: () => Promise<T | undefined>
  ): Promise<T> {
    const started = this.now();
    for (;;) {
      signal?.throwIfAborted();
      let value: T | undefined;
      try {
        value = await step();
      } catch (err) {
        if (signal?.aborted) throw signal.reason;
        if (!transient(err)) throw err;
      }
      if (value !== undefined) return value;
      const waited = this.now() - started;
      if (waited >= timeoutMs) throw new WaitTimeoutError(what, waited);
      await this.sleep(Math.min(intervalMs, timeoutMs - waited), signal);
    }
  }

  // The per-field sums of a verified election, decoded with the policy bound to its key set.
  private async fieldTally(
    id: Hex,
    list: string,
    lanes: string[],
    signal?: AbortSignal
  ): Promise<bigint[] | null> {
    const route = electionRoute(id);
    const info = await this.ctx.transport().get(route, { signal });
    let policy: Uint8Array;
    try {
      policy = await this.ctx.transport().get(`${route}/policy`, {
        signal,
        maxBytes: MAX_POLICY_BYTES,
      });
    } catch (err) {
      if (signal?.aborted) throw signal.reason;
      if (notFound(err)) return null;
      throw err;
    }
    const pinHex = this.created.get(id)?.paramsHex;
    const pin = pinHex === undefined ? null : hexToBytes(pinHex);
    const values = toBigUint64Array(
      lanes.map(v => BigInt(v)),
      'tally'
    );
    const sums = await this.op(async lease => {
      const set = await lease.call('trusted_parse', [list]);
      const keys = await lease.call('keyset_open', [info, id, set, false, false, pin, null], {
        route,
      });
      const k = JSON.parse(await lease.call('KeySet.describe', [keys])) as KeySetJson;
      if (!k.verified) return null;
      const opened = await lease.call('policy_open', [policy, keys], { route: `${route}/policy` });
      return lease.call('Policy.decode_tally', [opened, values]);
    }, signal);
    return sums === null ? null : Array.from(sums);
  }
}

/**
 * A saved draft (`serializePreparedElection`), parsed strictly. Its params bytes are decoded in
 * WASM and must derive its election id; `submitElection` re-derives every other field.
 */
export const parsePreparedElection = async (
  json: string,
  options?: { runtime?: WardensRuntime }
): Promise<PreparedElection> => {
  const prepared = parsePreparedShape(json);
  const runtime = runtimeOption(options);
  const signing = JSON.parse(
    await runtime.call('election_create_signing', [hexToBytes(prepared.paramsHex, 'paramsHex')])
  ) as SigningJson;
  for (const [field, value] of [
    ['electionId', prepared.electionId],
    ['params.electionId', prepared.params.electionId],
  ] as const) {
    if (value !== signing.electionId) throw new InvalidInputError('prepared_mismatch', field);
  }
  return prepared;
};
