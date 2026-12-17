import type { CallOptions } from '../config';
import type { Receipt } from '../receipt/receipt';
import type { CheckKind, Progress, Report, Verdict } from '../runtime/wasmTypes';
import type { TrustSource } from '../trust/trustedWardens';
import type { Hex } from '../types';

export type { CheckKind, Progress, ReceiptReport, Report, Verdict } from '../runtime/wasmTypes';

/**
 * Progress of a whole-election check, after each batch. `batchesDone` starts again at 0 when
 * `phase` turns from `batches` to `revisit`.
 */
export type VerifyProgress = Progress;

export const VERDICTS: readonly Verdict[] = [
  'verified',
  'refuted',
  'incomplete',
  'notClosed',
  'cancelled',
];

export const CHECK_KINDS: readonly CheckKind[] = ['full', 'fullWithProofs', 'light'];

/** Options of `verifyElection`. */
export interface VerifyOptions extends CallOptions {
  /** Also check every ballot's validity proof (verified elections). Default false. */
  checkBallotProofs?: boolean;
  /** A full Receipt pins its params; a bare digest is an unpinned lookup. */
  receipt?: Receipt | Hex;
  onProgress?: (progress: VerifyProgress) => void;
  /** Check against the hub's own `/v1/wardens`; allowed only when no trusted list is configured. */
  selfConsistency?: boolean;
}

/** Whole-election and receipt checks (SDK spec §6). Each resolves with one run's report. */
export interface VerifierService {
  verifyElection(electionId: Hex, options?: VerifyOptions): Promise<Report>;
  checkReceipt(receipt: Receipt | string, options?: CallOptions): Promise<Report>;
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
  onProgress?: (progress: Progress) => void;
  /** Aborting ends the run with a `cancelled` report. */
  signal?: AbortSignal;
}

/** Something that runs the wasm verifier: on the SDK's runtime, U0's worker client, or a mock. */
export interface Verifier {
  verifyElection(request: VerifyElectionRequest, options?: VerifierRunOptions): Promise<Report>;
  checkReceipt(request: CheckReceiptRequest, options?: VerifierRunOptions): Promise<Report>;
  /** Frees the worker or the module. */
  dispose?(): void;
}

/**
 * The verifier exports of the wasm package (wasm-bindgen). The web target also exports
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
