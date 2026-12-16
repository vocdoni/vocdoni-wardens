import { contextOf, localReport, parseProgress, parseReport, type ReportContext } from './report';
import type {
  CheckReceiptRequest,
  Verifier,
  VerifierModule,
  VerifierModuleLoader,
  VerifierRunOptions,
  VerificationReport,
  VerifyElectionRequest,
} from './types';
import { sha256Hex } from '../utils/sha256';

/** The fingerprint a locally built report carries: of the list text, or none for `hub`. */
export const fingerprintOf = (request: { trustSource: string; trustedListText: string }) =>
  request.trustSource === 'hub' ? null : sha256Hex(request.trustedListText);

export const errorMessage = (err: unknown): string =>
  err instanceof Error ? err.message : typeof err === 'string' ? err : 'unknown error';

/** Loads a module once and runs the web target's init; a failed load is retried on the next call. */
export const moduleOnce = (load: VerifierModuleLoader): (() => Promise<VerifierModule>) => {
  let ready: Promise<VerifierModule> | undefined;
  return () => {
    ready ??= (async () => {
      const mod = await load();
      if (typeof mod.default === 'function') await mod.default();
      return mod;
    })().catch(err => {
      ready = undefined;
      throw err;
    });
    return ready;
  };
};

/** Calls the module's export for a request; the raw answer is parsed by the caller. */
export const callModule = (
  mod: VerifierModule,
  request: VerifyElectionRequest | CheckReceiptRequest,
  onProgress: (raw: unknown) => void
): Promise<unknown> =>
  'expectedParamsHex' in request
    ? mod.check_receipt(
        request.hubUrl,
        request.electionId,
        request.pkgDigest,
        request.trustedListText,
        request.trustSource,
        request.expectedParamsHex
      )
    : mod.verify_election(
        request.hubUrl,
        request.electionId,
        request.trustedListText,
        request.trustSource,
        request.checkBallotProofs,
        request.receipt,
        onProgress
      );

/** Resolves with `cancelled` when the signal aborts, whatever the run does afterwards. */
export const raceAbort = (
  run: Promise<VerificationReport>,
  context: ReportContext,
  signal?: AbortSignal
): Promise<VerificationReport> => {
  if (!signal) return run;
  if (signal.aborted) return Promise.resolve(localReport('cancelled', context, null));
  return new Promise(resolve => {
    const onAbort = () => resolve(localReport('cancelled', context, null));
    signal.addEventListener('abort', onAbort, { once: true });
    void run.then(report => {
      signal.removeEventListener('abort', onAbort);
      resolve(report);
    });
  });
};

/**
 * A verifier that calls the wasm module in the current thread: the way to run it in Node, with
 * the package built `--target nodejs`. In a browser use `createVerifierWorker` instead, since a
 * check blocks the thread it runs on. Aborting abandons a run; it cannot stop the wasm.
 */
export const createWasmVerifier = (load: VerifierModuleLoader): Verifier => {
  const ready = moduleOnce(load);

  const run = (
    request: VerifyElectionRequest | CheckReceiptRequest,
    options: VerifierRunOptions = {}
  ): Promise<VerificationReport> => {
    const context = contextOf(request, fingerprintOf(request));
    const job = (async () => {
      try {
        const mod = await ready();
        const raw = await callModule(mod, request, p => {
          const progress = parseProgress(p);
          if (progress && !options.signal?.aborted) options.onProgress?.(progress);
        });
        return parseReport(raw, context);
      } catch (err) {
        // A rejection or a trap: the run did not finish, which is all that can be said.
        return localReport('incomplete', context, errorMessage(err));
      }
    })();
    return raceAbort(job, context, options.signal);
  };

  return { verifyElection: run, checkReceipt: run };
};
