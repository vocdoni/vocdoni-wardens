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
  VerifierUnavailableError,
  WardensError,
} from './errors';
import { PROTOCOL_VERSIONS, type ProtocolVersions } from './protocol/versions';
import { parseReceipt, type Receipt } from './receipt/receipt';
import { trustFor } from './trust/rules';
import { parseTrustedWardens, type TrustAnchor } from './trust/trustedWardens';
import type { Hex } from './types';
import { normalizeId } from './utils/hex';
import { ballotLimit, cliCommandFor, withinLimit, type VerificationPlan } from './verifier/limits';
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
      this.list = { text: this.config.trustedWardens, source, count: 0 };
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

  /** The configured list's source and size, after `init()`; `null` without a list. */
  get trust(): TrustAnchor | null {
    if (!this.list || !this.listChecked) return null;
    return { source: this.list.source, count: this.list.count, sha256: null };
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

  /** Ends what this SDK owns; never a verifier, signer or runtime it was given. */
  destroy(): Promise<void> {
    return Promise.resolve();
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
    const verifier = this.requireVerifier();
    const checkBallotProofs = options.checkBallotProofs ?? false;
    const receipt =
      options.receipt === undefined
        ? undefined
        : typeof options.receipt === 'string'
          ? normalizeId(options.receipt, 'package digest')
          : parseReceipt(options.receipt).pkgDigest;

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
    return this.requireVerifier().checkReceipt(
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
    this.list = { text, source, count };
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
    this.info = info;
    this.config.logger.info('hub checked', {
      protocol: info.protocolVersion,
      envelope: info.envelopeVersion,
      verified: info.verified,
    });
  }

  private requireInit(what: string) {
    if (!this.info) throw new NotInitializedError(what);
  }

  private requireVerifier(): Verifier {
    if (!this.config.verifier) {
      throw new VerifierUnavailableError(
        'no verifier is configured; pass `verifier` (createVerifierWorker or createWasmVerifier)'
      );
    }
    return this.config.verifier;
  }
}
