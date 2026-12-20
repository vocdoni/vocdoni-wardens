import type { ExplorerApi } from '../api/ExplorerApi';
import type { CallOptions } from '../config';
import { WardensError } from '../errors';
import type { Hex } from '../types';
import { normalizeId } from '../utils/hex';
import {
  PROOF_BYTES_PER_BALLOT,
  ballotLimit,
  cliCommandFor,
  withinLimit,
  type VerificationPlan,
} from './limits';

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

export interface PlanOptions extends CallOptions {
  checkBallotProofs?: boolean;
  /** Estimate the download from the first batch (one more read). Default true. */
  estimate?: boolean;
}

/**
 * Reads an election's size from the JSON API (reported by the hub) and says whether the wasm
 * verifier may check it, with an estimate of the download.
 */
export const planVerification = async (
  api: Pick<ExplorerApi, 'elections'>,
  hubUrl: string,
  electionId: Hex,
  options: PlanOptions = {}
): Promise<VerificationPlan> => {
  const id = normalizeId(electionId, 'election id');
  const checkBallotProofs = options.checkBallotProofs ?? false;
  const call = { signal: options.signal };
  const election = await api.elections.get(id, call);

  let estimatedBytes: number | null = null;
  if (options.estimate !== false && election.batchCount > 0 && election.ballotCount > 0) {
    try {
      const { ballots } = await api.elections.batchBallots(id, 0, { limit: 100 }, call);
      if (ballots.length > 0) {
        const mean = ballots.reduce((sum, b) => sum + b.sizeBytes, 0) / ballots.length;
        estimatedBytes = Math.round(mean * election.ballotCount);
      }
    } catch {
      // The estimate is a courtesy; the plan stands without it.
    }
  }
  if (estimatedBytes !== null && checkBallotProofs) {
    estimatedBytes += election.ballotCount * PROOF_BYTES_PER_BALLOT;
  }

  return {
    electionId: id,
    batchCount: election.batchCount,
    ballotCount: election.ballotCount,
    checkBallotProofs,
    maxBallots: ballotLimit(checkBallotProofs),
    allowed: withinLimit(election.ballotCount, checkBallotProofs),
    estimatedBytes,
    cliCommand: cliCommandFor(hubUrl, id, checkBallotProofs),
  };
};
