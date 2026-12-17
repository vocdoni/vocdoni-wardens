import type { TrustSource } from '../trust/trustedWardens';
import type { DecimalString } from '../utils/decimal';

/**
 * What a check established. `verified`: every check passed on the served data. `refuted`: the
 * data is wrong. `incomplete`: the check could not finish (fetch failure, cut-off, trap, limit,
 * missing policy) and says nothing about the election. `notClosed`: no manifest yet.
 */
export type Verdict = 'verified' | 'refuted' | 'incomplete' | 'notClosed' | 'cancelled';

export const VERDICTS: readonly Verdict[] = [
  'verified',
  'refuted',
  'incomplete',
  'notClosed',
  'cancelled',
];

/** `full`: the whole election. `fullWithProofs`: and every ballot proof. `light`: one receipt. */
export type CheckKind = 'full' | 'fullWithProofs' | 'light';

/** One warden's partial sums as the check saw them. */
export interface ReportPartial {
  index: number;
  sums: DecimalString[];
}

/** The fate of one package, from a check that was given its digest. */
export interface ReportReceipt {
  pkgDigest: string;
  logged: boolean | null;
  /** The package is its voter's final one (the highest rank). */
  final: boolean | null;
  excluded: boolean | null;
  counted: boolean | null;
}

/** The report of one verifier run. A report belongs to that run only. */
export interface VerificationReport {
  verdict: Verdict;
  hubUrl: string;
  electionId: string;
  paramsDigest: string | null;
  manifestHead: string | null;
  /** The state the check proved, e.g. `finished` or `failed_inconsistent`. */
  state: string | null;
  /** The tally the check itself computed, never the hub's JSON; `null` when there is none. */
  tally: DecimalString[] | null;
  consistency: string | null;
  excludedCount: number | null;
  partials: ReportPartial[] | null;
  checkKind: CheckKind;
  ballotProofsChecked: boolean;
  receipt: ReportReceipt | null;
  trustSource: TrustSource;
  trustListSha256: string | null;
  bytesReceived: number;
  error: string | null;
}

/** Progress of a whole-election check, reported after each batch. */
export interface VerificationProgress {
  batchesDone: number;
  batchesTotal: number | null;
  ballotsDone: number | null;
  bytesReceived: number | null;
  phase: string | null;
}

export interface VerifyElectionRequest {
  hubUrl: string;
  electionId: string;
  /** The trusted list text; empty when `trustSource` is `hub`. */
  trustedListText: string;
  trustSource: TrustSource;
  checkBallotProofs: boolean;
  /** Package digest whose fate the report should state. */
  receipt?: string;
  /** Params the run must find before any other fetch: a receipt's, never the hub's. */
  expectedParamsHex?: string;
}

export interface CheckReceiptRequest {
  hubUrl: string;
  electionId: string;
  pkgDigest: string;
  trustedListText: string;
  trustSource: TrustSource;
  /** The params the voter retained. Never params fetched in the same run. */
  expectedParamsHex: string;
}

export interface VerifierRunOptions {
  onProgress?: (progress: VerificationProgress) => void;
  /** Aborting ends the run with a `cancelled` report. */
  signal?: AbortSignal;
}

/** Something that runs the wasm verifier: in a Web Worker, in this thread, or a mock. */
export interface Verifier {
  verifyElection(
    request: VerifyElectionRequest,
    options?: VerifierRunOptions
  ): Promise<VerificationReport>;
  checkReceipt(
    request: CheckReceiptRequest,
    options?: VerifierRunOptions
  ): Promise<VerificationReport>;
  /** Frees the worker or the module. */
  dispose?(): void;
}

/**
 * The exports of the `wardens-sdk-wasm` package (wasm-bindgen). The web target also exports
 * `default`, its init function; the nodejs target does not.
 */
export interface VerifierModule {
  default?: (input?: unknown) => Promise<unknown>;
  verify_election(
    hubUrl: string,
    electionIdHex: string,
    trustedListText: string,
    trustSource: string,
    checkBallotProofs: boolean,
    receiptHex: string | undefined,
    expectedParamsHex: string | undefined,
    onProgress: (progress: unknown) => void
  ): Promise<unknown>;
  check_receipt(
    hubUrl: string,
    electionIdHex: string,
    pkgDigestHex: string,
    trustedListText: string,
    trustSource: string,
    expectedParamsHex: string
  ): Promise<unknown>;
}

/** Loads the wasm package, e.g. `() => import('./pkg/wardens_sdk_wasm.js')`. */
export type VerifierModuleLoader = () => Promise<VerifierModule>;
