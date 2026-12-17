import { ExplorerApi } from './api/ExplorerApi';
import type { HubInfo } from './api/types';
import {
  resolveConfig,
  type CallOptions,
  type ResolvedConfig,
  type WardensSDKConfig,
  type WardensSDKSettings,
} from './config';
import {
  HubVersionError,
  NotInitializedError,
  SignerError,
  WardensError,
  WasmError,
} from './errors';
import { HubTransport } from './hub/transport';
import { PUBLIC_KEY_BYTES } from './keys/serialize';
import { PROTOCOL_VERSIONS, type ProtocolVersions } from './protocol/versions';
import { parseReceipt, type Receipt } from './receipt/receipt';
import { createRuntime, defaultRuntime, runtimeOf } from './runtime/create';
import { wasmApiErrorDecoder } from './runtime/decoders';
import type { Runtime } from './runtime/runtime';
import type { TrustedSetJson } from './runtime/wasmTypes';
import type { WorkChannel } from './runtime/work';
import { trustFor } from './trust/rules';
import { parseTrustedWardens, type TrustAnchor } from './trust/trustedWardens';
import type { Hex } from './types';
import { normalizeId } from './utils/hex';
import { ballotLimit, cliCommandFor, withinLimit, type VerificationPlan } from './verifier/limits';
import { createRuntimeVerifier } from './verifier/runtime';
import type { VerificationProgress, VerificationReport, Verifier } from './verifier/types';

/** Options of {@link WardensSDK.verifyElection}. */
export interface VerifyOptions extends CallOptions {
  /** Also check every ballot's validity proof (verified elections). Default false. */
  checkBallotProofs?: boolean;
  /** A receipt, or a package digest, whose fate the report should state. */
  receipt?: Receipt | Hex;
  onProgress?: (progress: VerificationProgress) => void;
  /** Check against the hub's own `/v1/wardens`; refused while a trusted list is configured. */
  selfConsistency?: boolean;
}

/** @deprecated Renamed {@link VerifyOptions}. */
export type VerifyElectionOptions = VerifyOptions;

/** The election is over the size limit of the wasm verifier; run `plan.cliCommand` instead. */
export class VerificationLimitError extends WardensError {
  constructor(readonly plan: VerificationPlan) {
    super(
      'VERIFICATION_LIMIT',
      `the election has ${plan.ballotCount} ballots, above the limit of ${plan.maxBallots} for ` +
        `this check; run: ${plan.cliCommand}`
    );
  }
}

interface TrustList {
  text: string;
  source: 'user' | 'config';
  count: number;
  /** From WASM, once a call has loaded it. */
  sha256: string | null;
}

/**
 * Reads a wardens hub and verifies what it serves. `sdk.api` returns data as the hub reports it
 * and works before `init()`; every other method needs `init()` and the trust rules of §3.
 */
export class WardensSDK {
  /** The protocol versions this build speaks; `init()` refuses a hub on others. */
  static readonly protocol: Readonly<ProtocolVersions> = PROTOCOL_VERSIONS;

  /** The JSON explorer API: data reported by the hub, not verified. */
  readonly api: ExplorerApi;

  private readonly config: ResolvedConfig;
  private list?: TrustList;
  private listChecked = false;
  private initializing?: Promise<void>;
  private info?: HubInfo;
  private ownedRuntime?: Runtime;
  private workChannel?: WorkChannel;
  private hubTransport?: HubTransport;
  private runtimeVerifier?: Verifier;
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
    });
    if (this.config.trustedWardens !== undefined) {
      const source = settings.trustSource ?? 'user';
      this.list = { text: this.config.trustedWardens, source, count: 0, sha256: null };
    }
  }

  /** The hub's base URL, normalized. */
  get hubUrl(): string {
    return this.config.settings.hubUrl;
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

  /**
   * Checks the trusted list's syntax, then reads `/explorer/v1/info` and refuses a hub on other
   * protocol versions (unless `verifyHub: false`). Idempotent; loads no WASM.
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
   * Ends this SDK's `work` worker and a runtime it owns; never a verifier, signer or runtime it
   * was given. Its calls in flight reject, and so do later ones that need WASM.
   */
  async destroy(): Promise<void> {
    this.destroyed = true;
    this.workChannel?.close();
    this.workChannel = undefined;
    await this.ownedRuntime?.destroy();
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

  /**
   * Verifies a whole election with the wasm verifier and resolves with a report whatever the
   * outcome. Throws only when the run cannot start: not initialized, no trust anchor, no
   * verifier, or over the size limit.
   */
  async verifyElection(electionId: Hex, options: VerifyOptions = {}): Promise<VerificationReport> {
    this.requireInit('verifyElection');
    const anchor = trustFor('verifyElection', this.list !== undefined, {
      selfConsistency: options.selfConsistency,
    });
    const id = normalizeId(electionId, 'election id');
    const verifier = this.verifier();
    const checkBallotProofs = options.checkBallotProofs ?? false;
    const pinned =
      options.receipt === undefined || typeof options.receipt === 'string'
        ? undefined
        : parseReceipt(options.receipt);
    const receipt =
      typeof options.receipt === 'string'
        ? normalizeId(options.receipt, 'package digest')
        : pinned?.pkgDigest;

    const plan = await this.planVerification(id, { checkBallotProofs, signal: options.signal });
    if (!plan.allowed) throw new VerificationLimitError(plan);

    const list = anchor === 'list' ? this.list : undefined;
    return verifier.verifyElection(
      {
        hubUrl: this.hubUrl,
        electionId: id,
        trustedListText: list?.text ?? '',
        trustSource: list?.source ?? 'hub',
        checkBallotProofs,
        receipt,
        // A full receipt pins the params the voter kept (SDK spec D19).
        expectedParamsHex: pinned?.paramsHex,
      },
      { onProgress: options.onProgress, signal: options.signal }
    );
  }

  /**
   * The light receipt check of a verified election: counted, or proven not in the counted set,
   * for the params the voter kept. Needs a trusted list. The hub sees which receipt is asked for.
   */
  async checkReceipt(
    receipt: Receipt | string,
    options: CallOptions = {}
  ): Promise<VerificationReport> {
    this.requireInit('checkReceipt');
    trustFor('checkReceipt', this.list !== undefined);
    const parsed = parseReceipt(receipt);
    const list = this.list as TrustList;
    return this.verifier().checkReceipt(
      {
        hubUrl: this.hubUrl,
        electionId: parsed.electionId,
        pkgDigest: parsed.pkgDigest,
        trustedListText: list.text,
        trustSource: list.source,
        // The voter's retained params: the SDK never fetches params for this check.
        expectedParamsHex: parsed.paramsHex,
      },
      { signal: options.signal }
    );
  }

  /**
   * Replaces the trusted list of later checks; throws `TrustAnchorError` on a malformed one and
   * leaves no list set.
   * @deprecated The list belongs in the configuration.
   */
  setTrustedWardens(text: string, source: 'user' | 'config' = 'user'): TrustAnchor {
    this.list = undefined;
    const count = parseTrustedWardens(text).length;
    this.list = { text, source, count, sha256: null };
    this.listChecked = true;
    return { source, count, sha256: null };
  }

  /** @deprecated The list belongs in the configuration. */
  clearTrustedWardens(): void {
    this.list = undefined;
  }

  /**
   * Reads the size of an election and says whether the wasm verifier may check it, with an
   * estimate of the download.
   * @deprecated The verifier integration replaces it.
   */
  async planVerification(
    electionId: Hex,
    options: { checkBallotProofs?: boolean; signal?: AbortSignal } = {}
  ): Promise<VerificationPlan> {
    const id = normalizeId(electionId, 'election id');
    const checkBallotProofs = options.checkBallotProofs ?? false;
    const call = { signal: options.signal };
    const election = await this.api.elections.get(id, call);

    let estimatedBytes: number | null = null;
    if (election.batchCount > 0 && election.ballotCount > 0) {
      try {
        const { ballots } = await this.api.elections.batchBallots(id, 0, { limit: 100 }, call);
        if (ballots.length > 0) {
          const mean = ballots.reduce((sum, b) => sum + b.sizeBytes, 0) / ballots.length;
          estimatedBytes = Math.round(mean * election.ballotCount);
        }
      } catch {
        // The estimate is a courtesy; the plan stands without it.
      }
    }

    return {
      electionId: id,
      batchCount: election.batchCount,
      ballotCount: election.ballotCount,
      checkBallotProofs,
      maxBallots: ballotLimit(checkBallotProofs),
      allowed: withinLimit(election.ballotCount, checkBallotProofs),
      estimatedBytes,
      cliCommand: cliCommandFor(this.hubUrl, id, checkBallotProofs),
    };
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
      verified: info.verified,
    });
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

  private verifier(): Verifier {
    if (this.config.verifier) return this.config.verifier;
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
    const list = this.list;
    if (list && list.text === request.trustedListText && list.sha256 !== null) return list.sha256;
    const described = JSON.parse(
      await this.runtime().call('trusted_describe', [request.trustedListText])
    ) as TrustedSetJson;
    if (this.list === list && list?.text === request.trustedListText)
      list.sha256 = described.sha256;
    return described.sha256;
  }
}
