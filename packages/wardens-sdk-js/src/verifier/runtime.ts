import { WasmError } from '../errors';
import { messageOf } from '../runtime/protocol';
import type { Runtime } from '../runtime/runtime';
import { contextOf, localReport, parseProgress, parseReport } from './report';
import type {
  CheckReceiptRequest,
  Verifier,
  VerifierRunOptions,
  VerificationReport,
  VerifyElectionRequest,
} from './types';

/**
 * The verifier on a runtime, each run in a `verify` instance of its own. A module that fails to
 * load or its pin throws `WasmError`; a trap gives `incomplete`, an abort `cancelled`.
 */
export const createRuntimeVerifier = (
  runtime: () => Runtime,
  fingerprint: (request: { trustSource: string; trustedListText: string }) => Promise<string | null>
): Verifier => {
  const run = async (
    request: VerifyElectionRequest | CheckReceiptRequest,
    options: VerifierRunOptions = {}
  ): Promise<VerificationReport> => {
    const { signal } = options;
    const context = contextOf(request, await fingerprint(request));
    if (signal?.aborted) return localReport('cancelled', context, null);
    const rt = runtime();
    await rt.loadModule();
    const onProgress = (raw: unknown) => {
      const progress = parseProgress(raw);
      if (progress && !signal?.aborted) options.onProgress?.(progress);
    };
    try {
      const raw =
        'pkgDigest' in request
          ? await rt.verify(
              'check_receipt',
              [
                request.hubUrl,
                request.electionId,
                request.pkgDigest,
                request.trustedListText,
                request.trustSource,
                request.expectedParamsHex,
              ],
              { signal }
            )
          : await rt.verify(
              'verify_election',
              [
                request.hubUrl,
                request.electionId,
                request.trustedListText,
                request.trustSource,
                request.checkBallotProofs,
                request.receipt ?? null,
                request.expectedParamsHex ?? null,
              ],
              { signal, onProgress }
            );
      return parseReport(raw, context);
    } catch (err) {
      if (signal?.aborted) return localReport('cancelled', context, null);
      const error =
        err instanceof WasmError && err.reason === 'trap'
          ? 'the verifier trapped'
          : `the verifier stopped: ${messageOf(err)}`;
      return localReport('incomplete', context, error);
    }
  };

  return { verifyElection: run, checkReceipt: run };
};
