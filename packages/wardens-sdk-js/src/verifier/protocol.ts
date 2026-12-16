import type { CheckReceiptRequest, VerifyElectionRequest } from './types';

/** Main thread to worker: run one check. */
export interface WorkerRequest {
  id: number;
  request: VerifyElectionRequest | CheckReceiptRequest;
}

/** Worker to main thread. `report` is the verifier's raw answer, parsed on the main thread. */
export type WorkerResponse =
  | { id: number; type: 'progress'; progress: unknown }
  | { id: number; type: 'report'; report: unknown }
  | { id: number; type: 'error'; message: string };

// Method-style declaration, so that a DOM `Worker`, whose handlers take full events, fits.
type Handler<E> = { handle(event: E): void }['handle'];

/** The part of a `Worker` the SDK uses, so that tests and other runtimes can supply their own. */
export interface WorkerLike {
  postMessage(message: WorkerRequest): void;
  terminate(): void;
  onmessage: Handler<{ data: WorkerResponse }> | null;
  onerror: Handler<{ message?: string }> | null;
}
