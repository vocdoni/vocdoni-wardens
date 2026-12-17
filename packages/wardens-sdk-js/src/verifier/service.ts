import type { ExplorerApi } from '../api/ExplorerApi';
import type { CallOptions } from '../config';
import { ReceiptError } from '../errors';
import { receiptOf, receiptShape, type Receipt } from '../receipt/receipt';
import { messageOf } from '../runtime/protocol';
import { trustFor } from '../trust/rules';
import type { Hex } from '../types';
import { normalizeId } from '../utils/hex';
import type { VerificationPlan } from './limits';
import { planVerification, VerificationLimitError } from './plan';
import { contextOf, localReport } from './report';
import type {
  Report,
  Verifier,
  VerifierService,
  VerifyElectionRequest,
  VerifyOptions,
} from './types';

/** What the verifier service takes from its SDK (wired by the facade). */
export interface VerifierContext {
  /** Throws `NotInitializedError` before `init()`. */
  requireInit(call: string): void;
  /** The configured trusted list, if any. */
  trustedList(): { text: string; source: 'user' | 'config' } | undefined;
  readonly hubUrl: string;
  readonly api: Pick<ExplorerApi, 'elections'>;
  /** Runs the checks on the SDK's runtime. */
  runner(): Verifier;
  /** Whether the browser size limit applies: native callers are not limited. */
  sizeLimited(): boolean;
  /** The list's SHA-256 from WASM; `null` for `hub`. */
  fingerprint(request: { trustSource: string; trustedListText: string }): Promise<string | null>;
}

// A full Receipt pins its params (SDK spec D19); a bare digest is an unpinned lookup.
const receiptArgs = (receipt: Receipt | Hex | undefined, electionId: Hex) => {
  if (receipt === undefined) return {};
  if (typeof receipt === 'string') return { receipt: normalizeId(receipt, 'package digest') };
  const parsed = receiptShape(receipt);
  if (parsed.electionId !== electionId)
    throw new ReceiptError('the receipt is of another election');
  return { receipt: parsed.pkgDigest, expectedParamsHex: parsed.paramsHex };
};

/**
 * Whole-election and receipt checks with the wasm verifier (SDK spec §6, parent §4). Each
 * resolves with one run's report whatever its verdict, and throws only when the run cannot
 * start: not initialized, no trust anchor, bad input, no usable WASM, or over the size limit.
 * An election whose size the hub does not give is an `incomplete` report.
 */
export class ElectionVerifier implements VerifierService {
  constructor(private readonly ctx: VerifierContext) {}

  /**
   * The full check, with the fate of `receipt` when given. `selfConsistency` anchors it on the
   * hub's own warden list (`trustSource: 'hub'`) and is refused beside a configured list.
   */
  async verifyElection(electionId: Hex, options: VerifyOptions = {}): Promise<Report> {
    this.ctx.requireInit('verifyElection');
    const list = this.ctx.trustedList();
    const anchor = trustFor('verifyElection', list !== undefined, {
      selfConsistency: options.selfConsistency,
    });
    const id = normalizeId(electionId, 'election id');
    const checkBallotProofs = options.checkBallotProofs ?? false;
    const receipt = receiptArgs(options.receipt, id);
    const runner = this.ctx.runner();
    const { signal } = options;
    const listed = anchor === 'list' ? list : undefined;
    const request: VerifyElectionRequest = {
      hubUrl: this.ctx.hubUrl,
      electionId: id,
      // A self-consistency run passes no list: the crate then reads the hub's /v1/wardens.
      trustedListText: listed?.text ?? '',
      trustSource: listed?.source ?? 'hub',
      checkBallotProofs,
      ...receipt,
    };

    // A courtesy bound on the hub's own counts; an abort here becomes the run's cancelled report.
    if (!signal?.aborted) {
      let plan: VerificationPlan | undefined;
      try {
        plan = await planVerification(this.ctx.api, this.ctx.hubUrl, id, {
          checkBallotProofs,
          estimate: false,
          signal,
        });
      } catch (err) {
        if (!signal?.aborted) {
          const context = contextOf(request, await this.ctx.fingerprint(request));
          const why = `the hub did not give the election's size, so the check did not run`;
          return localReport('incomplete', context, `${why}: ${messageOf(err)}`);
        }
      }
      if (plan && !plan.allowed && this.ctx.sizeLimited()) throw new VerificationLimitError(plan);
    }

    return runner.verifyElection(request, { onProgress: options.onProgress, signal });
  }

  /**
   * The light check of a verified election: counted, or proven not in the counted set, for the
   * params the receipt holds. Needs a trusted list; the hub sees which receipt is asked for.
   */
  async checkReceipt(receipt: Receipt | string, options: CallOptions = {}): Promise<Report> {
    this.ctx.requireInit('checkReceipt');
    const list = this.ctx.trustedList();
    trustFor('checkReceipt', list !== undefined);
    const { text, source } = list as NonNullable<typeof list>;
    const parsed = receiptOf(receipt);
    return this.ctx.runner().checkReceipt(
      {
        hubUrl: this.ctx.hubUrl,
        electionId: parsed.electionId,
        pkgDigest: parsed.pkgDigest,
        trustedListText: text,
        trustSource: source,
        // The voter's retained params: the SDK never fetches params for this check.
        expectedParamsHex: parsed.paramsHex,
      },
      { signal: options.signal }
    );
  }
}
