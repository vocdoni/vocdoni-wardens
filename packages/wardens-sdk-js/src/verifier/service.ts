import type { ExplorerApi } from '../api/ExplorerApi';
import type { CallOptions } from '../config';
import { HubApiError, HubHttpError, ReceiptError, VerificationError } from '../errors';
import { MAX_POLICY_BYTES, type HubTransport } from '../hub/transport';
import { toBigUint64Array } from '../integers';
import { isReceiptCode } from '../receipt/code';
import { receiptOf, receiptShape, type Receipt } from '../receipt/receipt';
import type { OpArgs, OpName, OpResult } from '../runtime/ops';
import { messageOf } from '../runtime/protocol';
import { trustFor } from '../trust/rules';
import type { Hex } from '../types';
import { normalizeId } from '../utils/hex';
import type { VerificationPlan } from './limits';
import { planVerification, VerificationLimitError } from './plan';
import { RECEIPT_PARAMS_MISMATCH, contextOf, localReport } from './report';
import type {
  BallotPolicy,
  DecodedTally,
  DecodeTallyOptions,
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
  /** The postcard client of the hub's `/v1` routes. */
  transport(): Pick<HubTransport, 'get'>;
  /** A stateless WASM call on hub bytes of `route`. */
  call<K extends OpName>(op: K, args: OpArgs<K>, route: string): Promise<OpResult<K>>;
}

/** `policy_view`'s JSON (the crate's `PolicyViewJson`). */
interface PolicyViewJson {
  electionId: string;
  sha256: string;
  policyDigest: string;
  rulesDigest: string;
  paramsDigest: string;
  maxWeight: string;
  mode: {
    numFields: number;
    minValue: string;
    maxValue: string;
    uniqueValues: boolean;
    costExponent: number;
    maxValueSum: string;
    minValueSum: string;
    costFromWeight: boolean;
    weighted: boolean;
  };
  packing: { bits: number; slots: number; lanes: number };
  fieldTally: string[] | null;
}

const policyOf = ({ fieldTally: _, maxWeight, mode, ...rest }: PolicyViewJson): BallotPolicy => ({
  ...rest,
  maxWeight: BigInt(maxWeight),
  mode: {
    ...mode,
    minValue: BigInt(mode.minValue),
    maxValue: BigInt(mode.maxValue),
    maxValueSum: BigInt(mode.maxValueSum),
    minValueSum: BigInt(mode.minValueSum),
  },
});

const notFound = (err: unknown) =>
  (err instanceof HubApiError && err.hubCode === 'NotFound') ||
  (err instanceof HubHttpError && err.status === 404);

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
    let given = options.receipt;
    if (isReceiptCode(given)) {
      const resolved = await this.resolveCode(given, options.signal);
      if (!('paramsHex' in resolved)) return resolved;
      given = resolved;
    }
    const receipt = receiptArgs(given, id);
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
    let parsed: Receipt;
    if (isReceiptCode(receipt)) {
      const resolved = await this.resolveCode(receipt, options.signal);
      if (!('paramsHex' in resolved)) return resolved;
      parsed = resolved;
    } else {
      parsed = receiptOf(receipt);
    }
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

  /**
   * The hub's policy of a verified election, strictly decoded in WASM: the ballot's fields and
   * rules. It is the hub's word until its `paramsDigest` equals one you trust.
   */
  async describePolicy(electionId: Hex, options: CallOptions = {}): Promise<BallotPolicy | null> {
    this.ctx.requireInit('describePolicy');
    const view = await this.policyView(normalizeId(electionId, 'election id'), null, options);
    return view && policyOf(view);
  }

  /**
   * The per-field sums of a verified election's lane tally, decoded in WASM with the hub's
   * policy. With `paramsDigest` (a verified report's), a policy of other params throws
   * `VerificationError`; without it the result is `authenticated: false`.
   */
  async decodeTally(
    electionId: Hex,
    lanes: readonly (string | bigint)[],
    options: DecodeTallyOptions = {}
  ): Promise<DecodedTally | null> {
    this.ctx.requireInit('decodeTally');
    const id = normalizeId(electionId, 'election id');
    const pinned =
      options.paramsDigest === undefined
        ? undefined
        : normalizeId(options.paramsDigest, 'params digest');
    const values = toBigUint64Array(
      lanes.map(v => BigInt(v)),
      'tally'
    );
    const view = await this.policyView(id, values, options);
    if (!view) return null;
    if (pinned !== undefined && view.paramsDigest !== pinned) {
      throw new VerificationError('policy_mismatch', 'the policy is not of the trusted params');
    }
    return {
      fields: view.fieldTally ?? [],
      policy: policyOf(view),
      authenticated: pinned !== undefined,
    };
  }

  /**
   * A verification code as the receipt it stands for, pinned to the params the hub serves once
   * their digest is the code's (SPEC.md "Verification code"). A code of other params is an
   * `incomplete` report with `receipt_params_mismatch`: the code is unsigned.
   */
  private async resolveCode(code: string, signal?: AbortSignal): Promise<Receipt | Report> {
    const parts = JSON.parse(await this.ctx.call('receipt_code_decode', [code], 'wasm')) as {
      electionId: Hex;
      pkgDigest: Hex;
    };
    const route = `/v1/elections/${parts.electionId}`;
    const info = await this.ctx.transport().get(route, { signal });
    try {
      return JSON.parse(
        await this.ctx.call('receipt_code_resolve', [code, info], route)
      ) as Receipt;
    } catch (err) {
      if (!(err instanceof VerificationError) || err.reason !== RECEIPT_PARAMS_MISMATCH) throw err;
      const list = this.ctx.trustedList();
      const context = {
        hubUrl: this.ctx.hubUrl,
        electionId: parts.electionId,
        checkKind: 'light' as const,
        trustSource: list?.source ?? ('hub' as const),
        trustListSha256: null,
        receipt: null,
      };
      return {
        ...localReport('incomplete', context, err.detail),
        errorCode: RECEIPT_PARAMS_MISMATCH,
      };
    }
  }

  private async policyView(
    id: Hex,
    lanes: BigUint64Array | null,
    { signal }: CallOptions
  ): Promise<PolicyViewJson | null> {
    const route = `/v1/elections/${id}/policy`;
    let bytes: Uint8Array;
    try {
      bytes = await this.ctx.transport().get(route, { signal, maxBytes: MAX_POLICY_BYTES });
    } catch (err) {
      if (notFound(err)) return null;
      throw err;
    }
    const view = JSON.parse(
      await this.ctx.call('policy_view', [bytes, lanes], route)
    ) as PolicyViewJson;
    if (view.electionId !== id) {
      throw new VerificationError('policy_mismatch', 'the policy is of another election');
    }
    return view;
  }
}
