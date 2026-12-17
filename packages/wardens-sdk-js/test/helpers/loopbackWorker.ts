import type {
  VerifierModuleLoader,
  VerifierWorkerLike,
  WorkerRequest,
  WorkerResponse,
} from '../../src';
import { serveVerifier, type WorkerScope } from '../../src/worker';

/**
 * A `Worker` that runs `serveVerifier` in this thread, with messages delivered asynchronously as
 * a real worker's are. `crash()` imitates the worker dying on a wasm trap.
 */
export const loopbackWorker = (load: VerifierModuleLoader) => {
  let alive = true;
  const scope: WorkerScope = {
    onmessage: null,
    postMessage: (message: WorkerResponse) => {
      setTimeout(() => alive && worker.onmessage?.({ data: structuredClone(message) }), 0);
    },
  };
  const worker: VerifierWorkerLike & { terminated: boolean; crash(message: string): void } = {
    terminated: false,
    onmessage: null,
    onerror: null,
    postMessage: (message: WorkerRequest) => {
      setTimeout(() => alive && scope.onmessage?.({ data: structuredClone(message) }), 0);
    },
    terminate: () => {
      alive = false;
      worker.terminated = true;
    },
    crash: (message: string) => worker.onerror?.({ message }),
  };
  serveVerifier(load, scope);
  return worker;
};
