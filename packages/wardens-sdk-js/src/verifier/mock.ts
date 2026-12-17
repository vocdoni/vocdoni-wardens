import type { VerifierModule } from './types';

/** The arguments of one call to a mock module, by name. */
export interface MockVerifierCall {
  kind: 'verifyElection' | 'checkReceipt';
  hubUrl: string;
  electionId: string;
  trustedListText: string;
  trustSource: string;
  checkBallotProofs: boolean;
  /** `receipt_hex` of `verify_election`, or `pkg_digest_hex` of `check_receipt`. */
  pkgDigest?: string;
  expectedParamsHex?: string;
}

export interface MockVerifierAnswer {
  /** The raw report to return: an object or a JSON string, as the wasm package may. */
  report: unknown;
  /** Batches to report progress for before answering. Default 0. */
  batches?: number;
}

export interface MockVerifierOptions {
  /** Delay between two progress steps, in ms. Default 0. */
  stepMs?: number;
}

const wait = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/**
 * A stand-in for the wasm package with the same exports, for development and tests without a
 * Rust build. `respond` decides each answer; throwing from it imitates a trap.
 */
export const createMockVerifierModule = (
  respond: (call: MockVerifierCall) => MockVerifierAnswer | Promise<MockVerifierAnswer>,
  options: MockVerifierOptions = {}
): VerifierModule => {
  const stepMs = options.stepMs ?? 0;
  return {
    async verify_election(
      hubUrl,
      electionId,
      trustedListText,
      trustSource,
      checkBallotProofs,
      receiptHex,
      expectedParamsHex,
      onProgress
    ) {
      const answer = await respond({
        kind: 'verifyElection',
        hubUrl,
        electionId,
        trustedListText,
        trustSource,
        checkBallotProofs,
        pkgDigest: receiptHex,
        expectedParamsHex,
      });
      const batches = answer.batches ?? 0;
      for (let done = 1; done <= batches; done++) {
        if (stepMs > 0) await wait(stepMs);
        onProgress({
          phase: 'batches',
          batchesDone: done,
          batchesTotal: batches,
          proofsChecked: 0,
        });
      }
      return answer.report;
    },
    async check_receipt(
      hubUrl,
      electionId,
      pkgDigest,
      trustedListText,
      trustSource,
      expectedParamsHex
    ) {
      const answer = await respond({
        kind: 'checkReceipt',
        hubUrl,
        electionId,
        trustedListText,
        trustSource,
        checkBallotProofs: false,
        pkgDigest,
        expectedParamsHex,
      });
      if (stepMs > 0) await wait(stepMs);
      return answer.report;
    },
  };
};
