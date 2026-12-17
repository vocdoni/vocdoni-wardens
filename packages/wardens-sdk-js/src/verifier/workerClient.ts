import { errorMessage, fingerprintOf } from './module';
import type { VerifierWorkerLike } from './protocol';
import { contextOf, localReport, parseProgress, parseReport } from './report';
import type {
  CheckReceiptRequest,
  Verifier,
  VerifierRunOptions,
  VerificationReport,
  VerifyElectionRequest,
} from './types';

/**
 * A verifier in the Web Worker `spawn` creates, whose script calls `serveVerifier`; it is
 * replaced after a cancel or any failure, as a wasm trap leaves the module unusable.
 * @deprecated The SDK runs checks on its WASM runtime.
 */
export const createVerifierWorker = (spawn: () => VerifierWorkerLike): Verifier => {
  let worker: VerifierWorkerLike | undefined;
  let nextId = 1;
  // One run at a time per worker: the wasm verifier is single-threaded.
  let queue: Promise<unknown> = Promise.resolve();

  const discard = () => {
    worker?.terminate();
    worker = undefined;
  };

  const runNow = (
    request: VerifyElectionRequest | CheckReceiptRequest,
    options: VerifierRunOptions
  ): Promise<VerificationReport> => {
    const context = contextOf(request, fingerprintOf(request));
    const { signal, onProgress } = options;
    if (signal?.aborted) return Promise.resolve(localReport('cancelled', context, null));

    return new Promise(resolve => {
      const id = nextId++;
      let current: VerifierWorkerLike;
      try {
        current = worker ??= spawn();
      } catch (err) {
        resolve(localReport('incomplete', context, `no verifier worker: ${errorMessage(err)}`));
        return;
      }

      const finish = (report: VerificationReport, drop: boolean) => {
        signal?.removeEventListener('abort', onAbort);
        current.onmessage = null;
        current.onerror = null;
        if (drop) discard();
        resolve(report);
      };
      const onAbort = () => finish(localReport('cancelled', context, null), true);

      current.onmessage = ({ data }) => {
        if (!data || data.id !== id) return;
        if (data.type === 'progress') {
          const progress = parseProgress(data.progress);
          if (progress) onProgress?.(progress);
        } else if (data.type === 'report') {
          finish(parseReport(data.report, context), false);
        } else {
          finish(localReport('incomplete', context, data.message), true);
        }
      };
      current.onerror = event =>
        finish(
          localReport('incomplete', context, event?.message || 'the verifier stopped unexpectedly'),
          true
        );
      signal?.addEventListener('abort', onAbort, { once: true });
      current.postMessage({ id, request });
    });
  };

  const run = (
    request: VerifyElectionRequest | CheckReceiptRequest,
    options: VerifierRunOptions = {}
  ): Promise<VerificationReport> => {
    const result = queue.then(() => runNow(request, options));
    queue = result;
    return result;
  };

  return { verifyElection: run, checkReceipt: run, dispose: discard };
};
