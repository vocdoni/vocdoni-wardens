import type * as Glue from '#wasm-glue';
import type { FromInstance, ToInstance } from '../../src/runtime/protocol';
import { createServer } from '../../src/runtime/serve';
import type { WorkerLike } from '../../src/runtime/types';
import * as fakeGlue from './fakeGlue';
import { fakeRuntime } from './fakeRuntime';

/** The arguments of one verifier call, by name. */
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
  /** The raw report: an object or a JSON string. */
  report: unknown;
  /** Batches to report progress for before answering. Default 0. */
  batches?: number;
}

const wait = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/** A worker in this thread serving `glue` over the runtime's RPC; it replies asynchronously. */
export const loopbackWorker = (glue: typeof Glue): WorkerLike => {
  const server = createServer(glue);
  const listeners: ((event: { data: FromInstance }) => void)[] = [];
  let alive = true;
  return {
    postMessage: message =>
      setTimeout(() => {
        if (!alive) return;
        server.handle(message as ToInstance, reply =>
          setTimeout(() => alive && listeners.forEach(l => l({ data: reply })), 0)
        );
      }, 0),
    terminate: () => {
      alive = false;
    },
    addEventListener: (type, listener) => {
      if (type === 'message') listeners.push(listener as (event: { data: FromInstance }) => void);
    },
  };
};

/**
 * A runtime whose `verify_election` and `check_receipt` answer with `respond`, on the fake glue
 * otherwise. Throwing from `respond` fails the call; a `WebAssembly.RuntimeError` is a trap.
 */
export const mockVerifierRuntime = (
  respond: (call: MockVerifierCall) => MockVerifierAnswer,
  options: { stepMs?: number; browser?: boolean } = {}
) => {
  const stepMs = options.stepMs ?? 0;
  const some = (value: string | null | undefined) => value ?? undefined;
  const glue = {
    ...fakeGlue,
    async verify_election(
      hubUrl: string,
      electionId: string,
      trustedListText: string,
      trustSource: string,
      checkBallotProofs: boolean,
      receiptHex: string | null,
      expectedParamsHex: string | null,
      onProgress: (progress: unknown) => void
    ) {
      const answer = respond({
        kind: 'verifyElection',
        hubUrl,
        electionId,
        trustedListText,
        trustSource,
        checkBallotProofs,
        pkgDigest: some(receiptHex),
        expectedParamsHex: some(expectedParamsHex),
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
    check_receipt(
      hubUrl: string,
      electionId: string,
      pkgDigest: string,
      trustedListText: string,
      trustSource: string,
      expectedParamsHex: string
    ) {
      const answer = respond({
        kind: 'checkReceipt',
        hubUrl,
        electionId,
        trustedListText,
        trustSource,
        checkBallotProofs: false,
        pkgDigest,
        expectedParamsHex,
      });
      return Promise.resolve(answer.report);
    },
  };
  return fakeRuntime(
    { workerFactory: () => loopbackWorker(glue as unknown as typeof Glue) },
    [],
    options.browser ?? false
  );
};
