import { ExplorerApi } from './api/ExplorerApi';
import type { WardensSDKConfig } from './core/config';
import { TrustListError, VerifierUnavailableError, WardensError } from './core/errors';
import { parseReceipt, type Receipt } from './receipt/receipt';
import {
  hubTrustAnchor,
  trustAnchorOf,
  type TrustAnchor,
  type TrustSource,
} from './trust/trustedWardens';
import { normalizeId } from './utils/hex';
import { normalizeHubUrl } from './utils/url';
import { ballotLimit, cliCommandFor, withinLimit, type VerificationPlan } from './verifier/limits';
import type { VerificationProgress, VerificationReport, Verifier } from './verifier/types';

/** Options of {@link WardensSDK.verifyElection}. */
export interface VerifyElectionOptions {
  /** Also check every ballot's validity proof (verified elections). Default false. */
  checkBallotProofs?: boolean;
  /** A receipt, or a package digest, whose fate the report should state. */
  receipt?: Receipt | string;
  onProgress?: (progress: VerificationProgress) => void;
  /** Aborting ends the run with a `cancelled` report. */
  signal?: AbortSignal;
}

/** The election is over the size limit of the wasm verifier; run `plan.cliCommand` instead. */
export class VerificationLimitError extends WardensError {
  constructor(readonly plan: VerificationPlan) {
    super(
      `the election has ${plan.ballotCount} ballots, above the limit of ${plan.maxBallots} for ` +
        `this check; run: ${plan.cliCommand}`
    );
  }
}

/**
 * Reads a wardens hub and verifies what it serves. `sdk.api` returns data as the hub reports it;
 * only `verifyElection` and `checkReceipt`, which run the wasm verifier, do not rest on its word.
 */
export class WardensSDK {
  /** The hub's base URL, normalised. */
  readonly hubUrl: string;
  /** The JSON explorer API: data reported by the hub, not verified. */
  readonly api: ExplorerApi;

  private trust?: TrustAnchor;
  private verifier?: Verifier;

  constructor(config: WardensSDKConfig) {
    this.hubUrl = normalizeHubUrl(config.hubUrl);
    this.api = new ExplorerApi(this.hubUrl, {
      fetch: config.fetch,
      timeoutMs: config.timeoutMs,
      busyRetries: config.busyRetries,
    });
    this.verifier = config.verifier;
    if (config.trustedWardens !== undefined) {
      if (config.trustSource === 'hub') {
        throw new TrustListError('trustSource "hub" takes no trusted list');
      }
      this.setTrustedWardens(config.trustedWardens, config.trustSource ?? 'user');
    } else if (config.trustSource === 'hub') {
      this.useHubWardens();
    } else if (config.trustSource !== undefined) {
      throw new TrustListError(`trustSource "${config.trustSource}" needs a trusted list`);
    }
  }

  /**
   * Sets the trusted-wardens list of every later check and returns its anchor (source, SHA-256,
   * wardens). Throws {@link TrustListError} on a malformed list and leaves no anchor set: a bad
   * list is never a reason to fall back to another.
   */
  setTrustedWardens(listText: string, source: Exclude<TrustSource, 'hub'> = 'user'): TrustAnchor {
    this.trust = undefined;
    this.trust = trustAnchorOf(listText, source);
    return this.trust;
  }

  /**
   * Chooses the hub's own warden list as the anchor. A check then only shows that the hub is
   * consistent with itself: its report has `trustSource: 'hub'` and must never be presented as
   * an independent verification.
   */
  useHubWardens(): TrustAnchor {
    this.trust = hubTrustAnchor();
    return this.trust;
  }

  /** Removes the anchor; checks throw until one is set again. */
  clearTrustedWardens(): void {
    this.trust = undefined;
  }

  /** The current trust anchor, if any. */
  getTrustAnchor(): TrustAnchor | undefined {
    return this.trust;
  }

  /** Sets how the wasm verifier runs. */
  setVerifier(verifier: Verifier | undefined): void {
    this.verifier = verifier;
  }

  /** Parses a receipt file `{electionId, pkgDigest, paramsHex}`; throws `ReceiptError`. */
  parseReceipt(json: unknown): Receipt {
    return parseReceipt(json);
  }

  /**
   * Reads the size of an election from the JSON API and says whether the wasm verifier may check
   * it, with an estimate of the download.
   */
  async planVerification(
    electionId: string,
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

  /**
   * Verifies a whole election with the wasm verifier and resolves with a report whatever the
   * outcome. Throws only when the run cannot start: no trust anchor, no verifier, or over the limit.
   */
  async verifyElection(
    electionId: string,
    options: VerifyElectionOptions = {}
  ): Promise<VerificationReport> {
    const id = normalizeId(electionId, 'election id');
    const trust = this.requireTrust();
    const verifier = this.requireVerifier();
    const checkBallotProofs = options.checkBallotProofs ?? false;
    const receipt =
      options.receipt === undefined
        ? undefined
        : typeof options.receipt === 'string'
          ? normalizeId(options.receipt, 'package digest')
          : options.receipt.pkgDigest;

    const plan = await this.planVerification(id, { checkBallotProofs, signal: options.signal });
    if (!plan.allowed) throw new VerificationLimitError(plan);

    return verifier.verifyElection(
      {
        hubUrl: this.hubUrl,
        electionId: id,
        trustedListText: trust.text,
        trustSource: trust.source,
        checkBallotProofs,
        receipt,
      },
      { onProgress: options.onProgress, signal: options.signal }
    );
  }

  /**
   * The light receipt check of a verified election: is this ballot counted, given the params the
   * voter kept? It relies on fewer than r dishonest wardens and cannot tell why a receipt is not
   * counted; `verifyElection` with `receipt` can. The hub sees which receipt is asked for.
   */
  async checkReceipt(
    receipt: Receipt | string,
    options: { signal?: AbortSignal } = {}
  ): Promise<VerificationReport> {
    const parsed = parseReceipt(receipt);
    const trust = this.requireTrust();
    const verifier = this.requireVerifier();
    return verifier.checkReceipt(
      {
        hubUrl: this.hubUrl,
        electionId: parsed.electionId,
        pkgDigest: parsed.pkgDigest,
        trustedListText: trust.text,
        trustSource: trust.source,
        // The voter's retained params: the SDK never fetches params for this check.
        expectedParamsHex: parsed.paramsHex,
      },
      { signal: options.signal }
    );
  }

  /** Frees the verifier's worker, if any. */
  dispose(): void {
    this.verifier?.dispose?.();
  }

  private requireTrust(): TrustAnchor {
    if (!this.trust) {
      throw new TrustListError(
        'no trusted-wardens list is set; call setTrustedWardens, or useHubWardens for a ' +
          'self-consistency check'
      );
    }
    return this.trust;
  }

  private requireVerifier(): Verifier {
    if (!this.verifier) {
      throw new VerifierUnavailableError(
        'no verifier is configured; pass `verifier` (createVerifierWorker or createWasmVerifier)'
      );
    }
    return this.verifier;
  }
}
