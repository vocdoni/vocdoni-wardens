/** Above this many ballots the in-browser check is refused; use `wardens-cli verify election`. */
export const MAX_BALLOTS = 100_000;
/** The same limit when every ballot proof is checked. */
export const MAX_BALLOTS_WITH_PROOFS = 2_000;

/** What a whole-election check will cost, read from the JSON API before it starts. */
export interface VerificationPlan {
  electionId: string;
  batchCount: number;
  ballotCount: number;
  checkBallotProofs: boolean;
  /** The ballot limit that applies to this check. */
  maxBallots: number;
  /** False when the election is over the limit; the check must then run natively. */
  allowed: boolean;
  /** Expected download in bytes, estimated from the first batch; `null` when unknown. */
  estimatedBytes: number | null;
  /** The command that runs the same check natively. */
  cliCommand: string;
}

/** The ballot limit of a check. */
export const ballotLimit = (checkBallotProofs: boolean): number =>
  checkBallotProofs ? MAX_BALLOTS_WITH_PROOFS : MAX_BALLOTS;

/** Whether an election of `ballotCount` ballots may be verified in wasm. */
export const withinLimit = (ballotCount: number, checkBallotProofs: boolean): boolean =>
  ballotCount <= ballotLimit(checkBallotProofs);

/** The native equivalent of a check, for elections over the limit. */
export const cliCommandFor = (
  hubUrl: string,
  electionId: string,
  checkBallotProofs: boolean
): string =>
  `wardens-cli verify election --hub ${hubUrl} --trusted trusted.txt --election ${electionId}` +
  (checkBallotProofs ? ' --proofs' : '');
