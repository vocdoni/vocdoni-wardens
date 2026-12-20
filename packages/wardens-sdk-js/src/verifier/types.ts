import type { CallOptions } from '../config';
import type { BallotMode } from '../organizer/types';
import type { Receipt } from '../receipt/receipt';
import type { CheckKind, Progress, Report, Verdict } from '../runtime/wasmTypes';
import type { TrustSource } from '../trust/trustedWardens';
import type { Hex } from '../types';

export type { CheckKind, Progress, ReceiptReport, Report, Verdict } from '../runtime/wasmTypes';

/**
 * Progress of a whole-election check, after each batch. `batchesDone` starts again at 0 when
 * `phase` turns from `batches` to `revisit`, and again in `proofs`, where it counts bodies.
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
  /**
   * Also check every ballot's validity proof. Default false (each adds about
   * `PROOF_BYTES_PER_BALLOT` to download and `PROOF_MS_PER_BALLOT` of work); a report without
   * them carries the warning `BALLOT_PROOFS_NOT_CHECKED`.
   */
  checkBallotProofs?: boolean;
  /** A full Receipt pins its params; a bare digest is an unpinned lookup. */
  receipt?: Receipt | Hex;
  onProgress?: (progress: VerifyProgress) => void;
  /** Check against the hub's own `/v1/wardens`; allowed only when no trusted list is configured. */
  selfConsistency?: boolean;
}

/** An election's ballot policy: the ballot's fields and how they pack into lanes. */
export interface BallotPolicy {
  electionId: Hex;
  /** Digest of the params the policy is of; it binds no other params. */
  paramsDigest: Hex;
  /** SHA-256 of the policy bytes. */
  sha256: Hex;
  policyDigest: Hex;
  rulesDigest: Hex;
  maxWeight: bigint;
  mode: BallotMode;
  /** Each of `lanes` lanes holds `slots` fields of `bits` bits. */
  packing: { bits: number; slots: number; lanes: number };
}

/** Options of `decodeTally`. */
export interface DecodeTallyOptions extends CallOptions {
  /** A digest you trust, such as a verified report's `paramsDigest`: the policy must be of it. */
  paramsDigest?: Hex;
}

/** A lane tally decoded into the policy's ballot fields. */
export interface DecodedTally {
  /** One sum per ballot field, as decimal strings. */
  fields: string[];
  policy: BallotPolicy;
  /** The policy is of the `paramsDigest` given; false: it is the hub's word. */
  authenticated: boolean;
}

/** Whole-election and receipt checks (SDK spec §6). Each resolves with one run's report. */
export interface VerifierService {
  verifyElection(electionId: Hex, options?: VerifyOptions): Promise<Report>;
  checkReceipt(receipt: Receipt | string, options?: CallOptions): Promise<Report>;
  /** The hub's policy of the election, as served; `null` when it serves none. */
  describePolicy(electionId: Hex, options?: CallOptions): Promise<BallotPolicy | null>;
  /** An election's lane tally as per-field sums; `null` when the hub serves no policy. */
  decodeTally(
    electionId: Hex,
    lanes: readonly (string | bigint)[],
    options?: DecodeTallyOptions
  ): Promise<DecodedTally | null>;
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

/** Runs the wasm verifier's checks on a runtime, each in a `verify` instance of its own. */
export interface Verifier {
  verifyElection(request: VerifyElectionRequest, options?: VerifierRunOptions): Promise<Report>;
  checkReceipt(request: CheckReceiptRequest, options?: VerifierRunOptions): Promise<Report>;
}
