import { WasmError } from '../errors';
import { fromPayload } from './errors';
import { messageOf, type FromInstance, type ToInstance } from './protocol';
import type { Server } from './serve';
import type { Role, WorkerLike } from './types';

/** How the host reaches an instance: a worker, or the in-process server of inline mode. */
export interface Link {
  post(message: ToInstance, transfer?: ArrayBuffer[]): void;
  terminate(): void;
  ref(): void;
  unref(): void;
}

export interface LinkEvents {
  message(message: FromInstance): void;
  /** The worker died: an uncaught error, a failed script load, an exit. */
  failure(message: string): void;
}

/** A {@link Link} over a DOM or a Node worker. */
export const workerLink = (worker: WorkerLike, on: LinkEvents): Link => {
  if (typeof worker?.addEventListener === 'function') {
    worker.addEventListener('message', event =>
      on.message((event as MessageEvent<FromInstance>).data)
    );
    worker.addEventListener('error', event => {
      (event as Event).preventDefault?.();
      on.failure(messageOf(event));
    });
  } else if (typeof worker?.on === 'function') {
    worker.on('message', data => on.message(data as FromInstance));
    worker.on('error', err => on.failure(messageOf(err)));
    worker.on('exit', () => on.failure('the worker exited'));
  } else {
    throw new WasmError('worker', 'a worker needs addEventListener or on');
  }
  return {
    post: (message, transfer) => worker.postMessage(message, transfer ?? []),
    terminate: () => void worker.terminate(),
    ref: () => worker.ref?.(),
    unref: () => worker.unref?.(),
  };
};

/** A {@link Link} to an in-process server; replies arrive asynchronously, as a worker's do. */
export const inlineLink = (server: Server, on: LinkEvents): Link => {
  let open = true;
  return {
    post: message =>
      queueMicrotask(() => {
        if (open) server.handle(message, reply => open && on.message(reply));
      }),
    terminate: () => {
      open = false;
    },
    ref: () => undefined,
    unref: () => undefined,
  };
};

export interface CallOptions {
  /** Progress values the op posts while it runs. An exception thrown here is ignored. */
  onProgress?: (value: unknown) => void;
  /** Buffers to move into the instance instead of copying; the caller loses them. */
  transfer?: ArrayBuffer[];
  /** The hub route whose bytes a decoder reads, for `HubDecodeError.route`. */
  route?: string;
}

interface Pending {
  resolve(value: unknown): void;
  reject(err: unknown): void;
  options: CallOptions;
}

/**
 * The host side of one instance: calls by id, results and errors as structured data. A worker
 * is referenced only while a call (or its start) is pending, so an idle runtime lets Node exit.
 */
export class Instance {
  readonly ready: Promise<void>;
  private readonly link: Link;
  private readonly pending = new Map<number, Pending>();
  private nextId = 1;
  private busy = 0;
  private started = false;
  private failure: WasmError | undefined;
  private settleReady!: { resolve(): void; reject(err: unknown): void };

  constructor(
    readonly role: Role | 'inline',
    connect: (on: LinkEvents) => Link,
    module: WebAssembly.Module,
    generation: number,
    private readonly onEnd: (instance: Instance) => void = () => undefined
  ) {
    this.ready = new Promise<void>((resolve, reject) => {
      this.settleReady = { resolve, reject };
    });
    this.ready.catch(() => undefined);
    this.link = connect({
      message: message => this.receive(message),
      failure: message =>
        this.kill(
          new WasmError(this.started ? 'worker' : 'load', `the ${role} instance died: ${message}`)
        ),
    });
    this.retain();
    this.link.post({ type: 'init', module, role, generation });
  }

  get alive(): boolean {
    return this.failure === undefined;
  }

  /** Calls `op`; rejects with the mapped SDK error, or `WasmError` when the instance dies. */
  call(op: string, args: unknown[], options: CallOptions = {}): Promise<unknown> {
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      this.pending.set(id, { resolve, reject, options });
      this.retain();
      try {
        this.link.post({ type: 'call', id, op, args }, options.transfer);
      } catch (err) {
        this.pending.delete(id);
        this.release();
        reject(
          new WasmError('worker', `cannot post to the ${this.role} instance: ${messageOf(err)}`)
        );
      }
    });
  }

  /** Ends the instance: pending calls reject with `error`; later calls too. */
  kill(error: WasmError): void {
    if (this.failure) return;
    this.failure = error;
    this.settleReady.reject(error);
    const pending = [...this.pending.values()];
    this.pending.clear();
    this.busy = 0;
    try {
      this.link.terminate();
    } catch {
      // A worker that cannot be terminated is gone already.
    }
    pending.forEach(p => p.reject(error));
    this.onEnd(this);
  }

  private receive(message: FromInstance) {
    if (this.failure || typeof message !== 'object' || message === null) return;
    switch (message.type) {
      case 'ready':
        this.started = true;
        this.release();
        this.settleReady.resolve();
        return;
      case 'init-error':
        this.kill(
          new WasmError('load', `the ${this.role} instance did not start: ${message.message}`)
        );
        return;
      case 'progress': {
        try {
          this.pending.get(message.id)?.options.onProgress?.(message.value);
        } catch {
          // A progress callback's exception does not stop the call.
        }
        return;
      }
      case 'result':
      case 'error': {
        const call = this.pending.get(message.id);
        if (!call) return;
        this.pending.delete(message.id);
        this.release();
        if (message.type === 'result') {
          call.resolve(message.value);
        } else {
          call.reject(fromPayload(message.error, call.options.route));
          // A trapped instance cannot be trusted with another call.
          if (message.error.type === 'trap') {
            this.kill(new WasmError('worker', `the ${this.role} instance trapped`));
          }
        }
      }
    }
  }

  private retain() {
    if (this.busy++ === 0) this.link.ref();
  }

  private release() {
    if (this.busy > 0 && --this.busy === 0) this.link.unref();
  }
}
