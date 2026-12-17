/**
 * The roles of a runtime's WASM instances: `keys` holds the `LocalSigner` seeds, `work` builds,
 * proves and checks, `verify` runs one verification. Hub bytes are never parsed in `keys`.
 */
export type Role = 'keys' | 'work' | 'verify';

/**
 * The part of a worker the runtime uses: a DOM `Worker`, or a Node `worker_threads` `Worker`,
 * which has `on` instead of `addEventListener`.
 */
export interface WorkerLike {
  postMessage(message: unknown, transfer: ArrayBuffer[]): void;
  terminate(): void | Promise<number>;
  addEventListener?(type: 'message' | 'error', listener: (event: unknown) => void): void;
  on?(type: 'message' | 'error' | 'exit', listener: (value: unknown) => void): void;
  /** Node: the runtime keeps a worker referenced only while one of its calls is pending. */
  ref?(): void;
  unref?(): void;
}

/** Options of {@link createRuntime}. */
export interface RuntimeOptions {
  /**
   * One in-process instance for every role, for hosts without workers and for tests. It has no
   * worker isolation: cancellation waits for the running call, and a trap ends the runtime.
   */
  inline?: boolean;
  /**
   * Where the `.wasm` is: a URL, a file path (Node) or its bytes. Default: the file shipped next
   * to the SDK. Whatever the source, the bytes must match the sha256 this build pins.
   */
  wasm?: string | URL | Uint8Array;
  /** Creates the worker of a role; it must run the SDK's worker entry (`./worker`). */
  workerFactory?: (role: Role) => WorkerLike;
}

/**
 * The WASM module and its workers: one `keys` worker, a `work` worker per SDK, a `verify` worker
 * per run. Several SDKs, signers and helpers may share one; whoever created it destroys it.
 */
export interface WardensRuntime {
  /**
   * Zeroizes every key of the runtime and waits for the acknowledgement, then ends its workers.
   * Calls still pending reject with `WasmError` `worker`; later calls reject too.
   */
  destroy(): Promise<void>;
}
