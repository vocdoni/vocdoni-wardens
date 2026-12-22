/** `JSON.parse(trustedSet.describe())`: the count and the SHA-256 of the list's exact text. */
export interface TrustedSetJson {
  count: number;
  sha256: string;
}

// The verifier's report and progress, as the crate's `.d.ts` declares them (js.rs `TS_TYPES`);
// test/verifier/unit/report.test.ts fails when the two differ.

export type Verdict = 'verified' | 'refuted' | 'incomplete' | 'notClosed' | 'cancelled';
export type CheckKind = 'full' | 'fullWithProofs' | 'light';
export type TrustSource = 'user' | 'config' | 'hub';
export interface ReceiptReport {
  pkgDigest: string;
  logged: boolean | null;
  batchNo: number | null;
  position: number | null;
  voterId: string | null;
  finalForVoter: boolean | null;
  excluded: boolean | null;
  counted: boolean;
  pinned: boolean;
  countedIndex: number | null;
  countedTotal: number | null;
}
/** One verifier run's report (parent spec §4); its verdict belongs to that run only. */
export interface Report {
  verdict: Verdict;
  hubUrl: string | null;
  electionId: string;
  paramsDigest: string | null;
  manifestHead: string | null;
  state: 'finished' | 'failed_inconsistent' | null;
  /** Decimal strings, per packed lane of the ballot policy, as the hub publishes it. */
  tally: string[] | null;
  consistency: 'consistent' | 'noCrossCheck' | null;
  excludedCount: number | null;
  partials: number | null;
  countedCount: number | null;
  checkKind: CheckKind;
  ballotProofsChecked: boolean;
  /**
   * The freeze binds the counted bodies; `false` for a freeze from before protocol 14, `null` when
   * not read.
   */
  bodiesBoundByFreeze: boolean | null;
  /** What the verdict does not cover, e.g. "ballot proofs not checked" (`BALLOT_PROOFS_NOT_CHECKED`). */
  warnings: string[];
  /** The receipt asked about; its fate fields are answers only when `verdict` is `verified`. */
  receipt: ReceiptReport | null;
  trustSource: TrustSource | null;
  trustListSha256: string | null;
  bytesReceived: number;
  error: string | null;
  /** Set for the reasons it names; `error` still has the text. */
  errorCode:
    | 'receipt_params_mismatch'
    | 'no_ballot_policy'
    | 'body_missing'
    | 'substituted'
    | 'complaint_missing'
    | null;
}
export interface Progress {
  /** In `proofs`, `batchesDone` and `batchesTotal` count counted bodies. */
  phase: 'batches' | 'revisit' | 'proofs';
  batchesDone: number;
  batchesTotal: number;
  proofsChecked: number;
}
