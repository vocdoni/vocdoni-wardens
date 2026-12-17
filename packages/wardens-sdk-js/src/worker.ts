/**
 * The Web Worker side of U0's verifier (`@vocdoni/wardens-sdk/verifier-worker`): a worker script
 * calls `serveVerifier(() => import('./pkg/wardens_sdk_wasm.js'))`. Deprecated with it.
 */
import { callModule, errorMessage, moduleOnce } from './verifier/module';
import type { WorkerRequest, WorkerResponse } from './verifier/protocol';
import type { VerifierModuleLoader } from './verifier/types';

/** The part of a worker's global scope the SDK uses. */
export interface WorkerScope {
  postMessage(message: WorkerResponse): void;
  onmessage: ((event: { data: WorkerRequest }) => void) | null;
}

// Progress and reports cross a structured clone; a Map or a string passes, a function does not.
const cloneable = (value: unknown): unknown => {
  if (value instanceof Map) return Object.fromEntries(value as Map<string, unknown>);
  return value;
};

/**
 * Answers verification requests with the wasm package `load` returns; raw reports are parsed on
 * the main thread.
 * @deprecated The SDK runs checks on its WASM runtime.
 */
export const serveVerifier = (
  load: VerifierModuleLoader,
  scope: WorkerScope = globalThis as unknown as WorkerScope
): void => {
  const ready = moduleOnce(load);
  scope.onmessage = ({ data }) => {
    const { id, request } = data;
    void (async () => {
      try {
        const mod = await ready();
        const report = await callModule(mod, request, progress =>
          scope.postMessage({ id, type: 'progress', progress: cloneable(progress) })
        );
        scope.postMessage({ id, type: 'report', report: cloneable(report) });
      } catch (err) {
        scope.postMessage({ id, type: 'error', message: errorMessage(err) });
      }
    })();
  };
};

export type { WorkerRequest, WorkerResponse } from './verifier/protocol';
export type { VerifierModule, VerifierModuleLoader } from './verifier/types';
