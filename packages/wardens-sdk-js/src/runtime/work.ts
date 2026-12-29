import { WasmError } from '../errors';
import type { CallOptions, Instance } from './instance';
import type { OpArgs, OpName, OpResult } from './ops';
import { isHandleRef, type HandleRef } from './protocol';
import type { Runtime } from './runtime';

/**
 * An operation's hold on its SDK's `work` instance, from its first handle to its last release.
 * Every handle a call returns is freed when the operation ends, unless freed before.
 */
export interface Lease {
  /** Aborted when the operation is cancelled or its SDK destroyed. */
  readonly signal: AbortSignal;
  call<K extends OpName>(op: K, args: OpArgs<K>, options?: CallOptions): Promise<OpResult<K>>;
  free(handle: HandleRef): Promise<void>;
}

export interface OperationOptions {
  signal?: AbortSignal;
  /**
   * End the instance after the operation, so that the next starts in a fresh one: for ballot
   * building, whose prover leaves buffers it does not clear. Inline mode cannot recycle.
   */
  recycle?: boolean;
}

class OperationLease implements Lease {
  private readonly stopper = new AbortController();
  private readonly owned = new Map<string, HandleRef>();
  private readonly inflight = new Set<Promise<unknown>>();
  private bound?: Promise<Instance>;
  private ended = false;

  constructor(private readonly instance: () => Promise<Instance>) {}

  get signal(): AbortSignal {
    return this.stopper.signal;
  }

  async call<K extends OpName>(
    op: K,
    args: OpArgs<K>,
    options?: CallOptions
  ): Promise<OpResult<K>> {
    this.throwIfStopped();
    // One instance per operation: its handles mean nothing anywhere else.
    this.bound ??= this.instance();
    const instance = await this.bound;
    this.throwIfStopped();
    const call = instance.call(op, args, options);
    this.inflight.add(call);
    try {
      const value = await call;
      if (isHandleRef(value)) this.owned.set(value.handle, value);
      this.throwIfStopped();
      return value as OpResult<K>;
    } finally {
      this.inflight.delete(call);
    }
  }

  async free(handle: HandleRef): Promise<void> {
    this.owned.delete(handle.handle);
    const instance = await this.bound;
    if (instance?.alive) await instance.call('free', [handle]);
  }

  stop(reason: unknown) {
    if (!this.stopper.signal.aborted) this.stopper.abort(reason);
  }

  /** Waits for the calls in flight, which in inline mode cannot be interrupted. */
  async settled(): Promise<void> {
    await Promise.allSettled([...this.inflight]);
  }

  async killBound(error: WasmError) {
    const instance = await this.bound?.catch(() => undefined);
    instance?.kill(error);
  }

  /** Frees what the operation still holds, or ends the instance when it is recycled. */
  async end(recycle: boolean) {
    this.ended = true;
    await this.settled();
    const instance = await this.bound?.catch(() => undefined);
    if (!instance?.alive) return;
    if (recycle) {
      instance.kill(new WasmError('worker', 'the work instance was recycled'));
      return;
    }
    const handles = [...this.owned.values()];
    this.owned.clear();
    await Promise.allSettled(handles.map(h => instance.call('free', [h])));
  }

  private throwIfStopped() {
    if (this.stopper.signal.aborted) throw this.stopper.signal.reason;
    if (this.ended) throw new WasmError('worker', 'the operation has ended');
  }
}

/**
 * The `work` instance of one SDK. Whole operations are serialized, so that cancelling one, which
 * ends the instance, destroys no other operation's handles and never a key (`keys` is separate).
 */
export class WorkChannel {
  private current?: Promise<Instance>;
  private tail: Promise<void> = Promise.resolve();
  private readonly leases = new Set<OperationLease>();
  private closedBy?: WasmError;

  constructor(
    private readonly runtime: Runtime,
    private readonly onClose: () => void = () => undefined
  ) {}

  /**
   * Runs `run` with a lease once the operations before it are done. An abort rejects with the
   * signal's reason: at once in worker mode, ending the instance, or when the call in flight
   * returns in inline mode. Either way the operation's later calls fail.
   */
  async operation<T>(
    run: (lease: Lease) => Promise<T>,
    options: OperationOptions = {}
  ): Promise<T> {
    const { signal, recycle = false } = options;
    if (this.closedBy) throw this.closedBy;
    signal?.throwIfAborted();

    const previous = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>(resolve => {
      release = resolve;
    });
    try {
      await untilAborted(previous, signal);
    } catch (err) {
      // Leave the queue in order: the next operation still waits for the previous one.
      void previous.then(release);
      throw err;
    }

    const lease = new OperationLease(() => this.instance());
    this.leases.add(lease);
    try {
      if (this.closedBy) throw this.closedBy;
      return await this.leased(run, lease, signal);
    } finally {
      this.leases.delete(lease);
      await lease.end(recycle && !this.runtime.inline);
      release();
    }
  }

  /** Ends the instance; running operations fail and later ones are refused. */
  close(error = new WasmError('worker', 'the SDK was destroyed')): void {
    if (this.closedBy) return;
    this.closedBy = error;
    this.leases.forEach(lease => lease.stop(error));
    if (!this.runtime.inline)
      void this.current?.then(
        instance => instance.kill(error),
        () => undefined
      );
    this.onClose();
  }

  private instance(): Promise<Instance> {
    if (this.closedBy) return Promise.reject(this.closedBy);
    const existing = this.current;
    const next = existing
      ? existing.then(
          instance => (instance.alive ? instance : this.runtime.spawn('work')),
          () => this.runtime.spawn('work')
        )
      : this.runtime.spawn('work');
    this.current = next;
    return next;
  }

  private leased<T>(
    run: (lease: Lease) => Promise<T>,
    lease: OperationLease,
    signal?: AbortSignal
  ): Promise<T> {
    const work = run(lease);
    if (!signal) return work;
    return new Promise<T>((resolve, reject) => {
      const onAbort = () => {
        lease.stop(signal.reason);
        if (this.runtime.inline) {
          void lease.settled().then(() => reject(signal.reason));
        } else {
          void lease.killBound(new WasmError('worker', 'the operation was cancelled'));
          reject(signal.reason);
        }
      };
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
      work.then(
        value => {
          signal.removeEventListener('abort', onAbort);
          resolve(value);
        },
        (err: unknown) => {
          signal.removeEventListener('abort', onAbort);
          reject(err);
        }
      );
    });
  }
}

const untilAborted = (wait: Promise<void>, signal?: AbortSignal): Promise<void> => {
  if (!signal) return wait;
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    void wait.then(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    });
  });
};
