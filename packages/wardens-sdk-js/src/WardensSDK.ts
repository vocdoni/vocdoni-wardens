import { ExplorerApi } from './api/ExplorerApi';
import type { HubInfo } from './api/types';
import {
  resolveConfig,
  type CallOptions,
  type ResolvedConfig,
  type WardensSDKConfig,
  type WardensSDKSettings,
} from './config';
import { CspIssuer } from './csp/CspIssuer';
import {
  hasHubErrorCode,
  HubVersionError,
  NotInitializedError,
  SignerError,
  VerificationError,
  WardensError,
  WasmError,
} from './errors';
import { HubTransport, MAX_POLICY_BYTES } from './hub/transport';
import { PUBLIC_KEY_BYTES } from './keys/serialize';
import { openMetadata, type MetadataDocument } from './metadata';
import { Organizer } from './organizer/organizer';
import type {
  CreateOptions,
  CreatedElection,
  ElectionConfig,
  ElectionResultInfo,
  ElectionStateInfo,
  OrganizerService,
  ReadyElection,
  WaitForReadyOptions,
  WaitForResultOptions,
} from './organizer/types';
import { PROTOCOL_VERSIONS, type ProtocolVersions } from './protocol/versions';
import type { Receipt } from './receipt/receipt';
import { createRuntime, defaultRuntime, runtimeOf } from './runtime/create';
import { wasmApiErrorDecoder } from './runtime/decoders';
import type { OpArgs, OpName, OpResult } from './runtime/ops';
import type { Runtime } from './runtime/runtime';
import type { TrustedSetJson } from './runtime/wasmTypes';
import type { WorkChannel } from './runtime/work';
import { parseTrustedWardens, type TrustAnchor } from './trust/trustedWardens';
import type { Hex } from './types';
import { createRuntimeVerifier } from './verifier/runtime';
import { ElectionVerifier } from './verifier/service';
import type { Report, Verifier, VerifierService, VerifyOptions } from './verifier/types';
import type { VoterContext } from './voter/context';
import type {
  BallotConfig,
  BallotStatusInfo,
  BallotWaitOptions,
  CastOptions,
  CastResult,
} from './voter/types';
import { VoterService } from './voter/VoterService';

interface TrustList {
  text: string;
  source: 'user' | 'config';
  count: number;
  /** From WASM, once a call has loaded it. */
  sha256: string | null;
}

/**
 * The SDK facade: `api` reads the hub as it reports itself and works before `init()`; the
 * organizer, voter, verifier and CSP services need `init()` and follow the trust rules of SDK
 * spec §3. The shortcuts below delegate to those services.
 */
export class WardensSDK {
  /**
   * The protocol versions this build speaks; `init()` refuses a hub on others. A getter, since a
   * static field becomes a top-level assignment that stops a bundler dropping the class.
   */
  static get protocol(): Readonly<ProtocolVersions> {
    return PROTOCOL_VERSIONS;
  }

  /** The JSON explorer API: data reported by the hub, not verified. */
  readonly api: ExplorerApi;

  private readonly config: ResolvedConfig;
  private readonly list?: TrustList;
  private listChecked = false;
  private initializing?: Promise<void>;
  private info?: HubInfo;
  private ownedRuntime?: Runtime;
  private workChannel?: WorkChannel;
  private hubTransport?: HubTransport;
  private runtimeVerifier?: Verifier;
  private organizerService?: Organizer;
  private voterService?: VoterService;
  private verifierService?: ElectionVerifier;
  private cspIssuer?: CspIssuer;
  private destroyed = false;

  /** Validates the configuration; throws `ConfigError`. Nothing is fetched or loaded. */
  constructor(config: WardensSDKConfig) {
    this.config = resolveConfig(config);
    const { settings } = this.config;
    this.api = new ExplorerApi({
      hubUrl: settings.hubUrl,
      fetch: this.config.fetch,
      timeoutMs: settings.timeouts.requestMs,
      logger: this.config.logger,
      openMetadata: (bytes, paramsHex, electionId, options) =>
        this.openDescription(bytes, paramsHex, electionId, options?.signal),
    });
    if (this.config.trustedWardens !== undefined) {
      const source = settings.trustSource ?? 'user';
      this.list = { text: this.config.trustedWardens, source, count: 0, sha256: null };
    }
  }

  /** The configuration with its defaults applied, without secrets. */
  get settings(): WardensSDKSettings {
    return structuredClone(this.config.settings);
  }

  /** `/explorer/v1/info` as read by `init()`. */
  get hubInfo(): HubInfo {
    if (!this.info) throw new NotInitializedError('hubInfo');
    return this.info;
  }

  /**
   * The configured list's source and size, after `init()`; `null` without a list. `sha256`, of
   * the exact text, is computed in WASM and stays `null` until a call has loaded it.
   */
  get trust(): TrustAnchor | null {
    if (!this.list || !this.listChecked) return null;
    return { source: this.list.source, count: this.list.count, sha256: this.list.sha256 };
  }

  /** Prepares, creates, closes and follows elections, signing with the configured signer. */
  get organizer(): OrganizerService {
    this.organizerService ??= new Organizer({
      requireInit: call => this.requireInit(call),
      trustedWardens: () => this.list?.text,
      signer: () => this.config.signer,
      clock: this.config.clock,
      logger: this.config.logger,
      transport: () => this.transport,
      work: () => this.work(),
      retry: this.config.settings.retry,
      verifyElection: (id, options) => this.verifier.verifyElection(id, options),
    });
    return this.organizerService;
  }

  /** Builds, casts and follows ballots, signing with the configured signer. */
  get voter(): VoterService {
    this.voterService ??= new VoterService(this.voterContext());
    return this.voterService;
  }

  /** Whole-election and receipt checks with the wasm verifier. */
  get verifier(): VerifierService {
    this.verifierService ??= new ElectionVerifier({
      requireInit: call => this.requireInit(call),
      trustedList: () => this.list,
      hubUrl: this.config.settings.hubUrl,
      api: this.api,
      runner: () => this.runner(),
      sizeLimited: () => this.runtime().browser,
      fingerprint: request => this.fingerprint(request),
      transport: () => this.transport,
      call: (op, args, route) => this.runtime().call(op, args, { route }),
    });
    return this.verifierService;
  }

  /** Issues CSP credentials with the configured signer as the CSP key. */
  get csp(): CspIssuer {
    this.cspIssuer ??= new CspIssuer(this.voterContext());
    return this.cspIssuer;
  }

  /**
   * Checks the trusted list's syntax, then reads `/explorer/v1/info` and refuses a hub on other
   * protocol versions (unless `verifyHub: false`), then the signer's public key. Idempotent;
   * loads no WASM.
   */
  init(): Promise<void> {
    this.initializing ??= this.initialize().catch((err: unknown) => {
      this.initializing = undefined;
      throw err;
    });
    return this.initializing;
  }

  isInitialized(): boolean {
    return this.info !== undefined;
  }

  /**
   * Ends this SDK's `work` worker and a runtime it owns; never a signer or runtime it was
   * given. Its calls in flight reject, and so do later ones that need WASM.
   */
  async destroy(): Promise<void> {
    this.destroyed = true;
    this.workChannel?.close();
    this.workChannel = undefined;
    await this.ownedRuntime?.destroy();
  }

  createElection(config: ElectionConfig, options?: CreateOptions): Promise<CreatedElection> {
    return this.organizer.createElection(config, options);
  }

  waitForReady(electionId: Hex, options?: WaitForReadyOptions): Promise<ReadyElection> {
    return this.organizer.waitForReady(electionId, options);
  }

  closeElection(electionId: Hex, options?: CallOptions): Promise<ElectionStateInfo> {
    return this.organizer.closeElection(electionId, options);
  }

  waitForResult(electionId: Hex, options?: WaitForResultOptions): Promise<ElectionResultInfo> {
    return this.organizer.waitForResult(electionId, options);
  }

  castBallot(config: BallotConfig, options?: CastOptions): Promise<CastResult> {
    return this.voter.castBallot(config, options);
  }

  waitForBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options?: BallotWaitOptions
  ): Promise<BallotStatusInfo> {
    return this.voter.waitForBallotStatus(electionId, pkgDigest, options);
  }

  /**
   * Verifies a whole election and resolves with the run's report whatever its verdict. A full
   * `receipt` pins its params; `selfConsistency` anchors on the hub's own warden list.
   */
  verifyElection(electionId: Hex, options?: VerifyOptions): Promise<Report> {
    return this.verifier.verifyElection(electionId, options);
  }

  /** The light check of one receipt; needs a trusted list. */
  checkReceipt(receipt: Receipt | string, options?: CallOptions): Promise<Report> {
    return this.verifier.checkReceipt(receipt, options);
  }

  /**
   * The runtime this SDK runs WASM on: its own, the one it was given, or the default one.
   * @internal
   */
  runtime(): Runtime {
    if (this.destroyed) throw new WasmError('worker', 'the SDK was destroyed');
    const choice = this.config.runtime;
    if (choice.kind === 'shared') return runtimeOf(choice.runtime);
    if (choice.kind === 'owned') {
      this.ownedRuntime ??= runtimeOf(createRuntime(choice.options));
      return this.ownedRuntime;
    }
    return defaultRuntime();
  }

  /**
   * This SDK's serialized `work` operations (SDK spec §1).
   * @internal
   */
  work(): WorkChannel {
    if (this.destroyed) throw new WasmError('worker', 'the SDK was destroyed');
    this.workChannel ??= this.runtime().openWork();
    return this.workChannel;
  }

  /**
   * The postcard client of the hub's `/v1` routes, its `ApiError`s decoded in WASM.
   * @internal
   */
  get transport(): HubTransport {
    const { settings } = this.config;
    this.hubTransport ??= new HubTransport({
      hubUrl: settings.hubUrl,
      fetch: this.config.fetch,
      timeouts: settings.timeouts,
      retry: settings.retry,
      logger: this.config.logger,
      decodeApiError: wasmApiErrorDecoder(() => this.runtime()),
    });
    return this.hubTransport;
  }

  private async initialize(): Promise<void> {
    if (this.list && !this.listChecked) {
      this.list.count = parseTrustedWardens(this.list.text).length;
      this.listChecked = true;
    }
    const info = await this.api.info();
    const expected = WardensSDK.protocol;
    if (
      this.config.settings.verifyHub &&
      (info.protocolVersion !== expected.protocol || info.envelopeVersion !== expected.envelope)
    ) {
      throw new HubVersionError(expected, {
        protocol: info.protocolVersion,
        envelope: info.envelopeVersion,
      });
    }
    await this.checkSigner();
    this.info = info;
    this.config.logger.info('hub checked', {
      protocol: info.protocolVersion,
      envelope: info.envelopeVersion,
    });
  }

  // A description is shown only under a served policy that binds the params; without one, or
  // with a policy of other params, it is a mismatch like a document that does not fit.
  private async openDescription(
    bytes: Uint8Array,
    paramsHex: Hex,
    electionId: Hex,
    signal?: AbortSignal
  ): Promise<MetadataDocument> {
    const mismatch = (detail: string, cause: unknown) =>
      new VerificationError('metadata_mismatch', detail, { cause });
    let policy: Uint8Array;
    try {
      policy = await this.transport.get(`/v1/elections/${electionId}/policy`, {
        signal,
        maxBytes: MAX_POLICY_BYTES,
      });
    } catch (err) {
      if (!hasHubErrorCode(err, 'NotFound')) throw err;
      throw mismatch('the hub serves no ballot policy for this election', err);
    }
    try {
      return await openMetadata(bytes, paramsHex, policy, electionId, { runtime: this.runtime() });
    } catch (err) {
      if (!(err instanceof VerificationError) || err.reason !== 'policy') throw err;
      throw mismatch(err.detail, err);
    }
  }

  // SDK spec §3 init step 3: the configured signer answers with a key of the right length.
  private async checkSigner(): Promise<void> {
    const { signer } = this.config;
    if (!signer) return;
    let publicKey: unknown;
    try {
      publicKey = await signer.getPublicKey();
    } catch (err) {
      if (err instanceof WardensError) throw err;
      throw new SignerError('rejected', 'the signer did not give its public key', { cause: err });
    }
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== PUBLIC_KEY_BYTES) {
      throw new SignerError(
        'bad_public_key',
        `the signer's public key is not ${PUBLIC_KEY_BYTES} bytes`
      );
    }
  }

  private requireInit(what: string) {
    if (!this.info) throw new NotInitializedError(what);
  }

  // The voter and CSP context; the transport is created on first use.
  private voterContext(): VoterContext {
    const { settings, signer, clock, logger } = this.config;
    // eslint-disable-next-line @typescript-eslint/no-this-alias
    const sdk = this;
    return {
      get transport() {
        return sdk.transport;
      },
      api: this.api,
      work: () => this.work(),
      call: <K extends OpName>(op: K, args: OpArgs<K>): Promise<OpResult<K>> =>
        this.runtime().call(op, args),
      signer,
      trustedWardens: this.list?.text,
      clock,
      logger,
      retry: settings.retry,
      submitMs: settings.timeouts.submitMs,
      requireInit: what => this.requireInit(what),
    };
  }

  private runner(): Verifier {
    this.runtimeVerifier ??= createRuntimeVerifier(
      () => this.runtime(),
      request => this.fingerprint(request)
    );
    return this.runtimeVerifier;
  }

  // The list's SHA-256 from WASM; `sdk.trust.sha256` is filled on the way.
  private async fingerprint(request: {
    trustSource: string;
    trustedListText: string;
  }): Promise<string | null> {
    if (request.trustSource === 'hub') return null;
    const { list } = this;
    if (list?.text === request.trustedListText && list.sha256 !== null) return list.sha256;
    const described = JSON.parse(
      await this.runtime().call('trusted_describe', [request.trustedListText])
    ) as TrustedSetJson;
    if (list?.text === request.trustedListText) list.sha256 = described.sha256;
    return described.sha256;
  }
}
