import { ConfigError, WasmError } from '../errors';
import { Instance, inlineLink, workerLink, type CallOptions } from './instance';
import { loadModule } from './loader';
import type { OpArgs, OpName, OpResult } from './ops';
import type { Platform } from './platform';
import { messageOf } from './protocol';
import type { Role, RuntimeOptions, WardensRuntime, WorkerLike } from './types';
import { WorkChannel } from './work';

type VerifyOp = 'verify_election' | 'check_receipt' | 'verify_election_bytes' | 'verify_group';

export interface VerifyCallOptions {
  signal?: AbortSignal;
  onProgress?: (value: unknown) => void;
}

const destroyedError = () => new WasmError('worker', 'the runtime was destroyed');

/** Checks {@link RuntimeOptions}; throws `ConfigError`. */
export const checkRuntimeOptions = (options: unknown): RuntimeOptions => {
  if (options === undefined) return {};
  if (typeof options !== 'object' || options === null) {
    throw new ConfigError('runtime options must be an object');
  }
  const { inline, wasm, workerFactory } = options as RuntimeOptions;
  if (inline !== undefined && typeof inline !== 'boolean') {
    throw new ConfigError('runtime.inline must be a boolean');
  }
  if (
    wasm !== undefined &&
    typeof wasm !== 'string' &&
    !(wasm instanceof URL) &&
    !(wasm instanceof Uint8Array)
  ) {
    throw new ConfigError('runtime.wasm must be a URL, a path or the bytes of the module');
  }
  if (workerFactory !== undefined && typeof workerFactory !== 'function') {
    throw new ConfigError('runtime.workerFactory must be a function');
  }
  return { inline, wasm, workerFactory };
};

/**
 * A {@link WardensRuntime}: the module, compiled once after its sha256 check, and its instances.
 * `keys` and the stateless helper are long-lived; `work` instances belong to a {@link WorkChannel}
 * of one SDK; a `verify` instance lives for one run. Inline mode serves all of them in-process.
 */
export class Runtime implements WardensRuntime {
  private module?: Promise<WebAssembly.Module>;
  private generation = 0;
  private readonly live = new Set<Instance>();
  private readonly slots = new Map<'keys' | 'helper' | 'inline', Promise<Instance>>();
  private readonly channels = new Set<WorkChannel>();
  private destroying?: Promise<void>;
  private readonly options: RuntimeOptions;

  constructor(
    options: RuntimeOptions,
    private readonly platform: Platform,
    private readonly pin: string | null
  ) {
    this.options = checkRuntimeOptions(options);
  }

  get browser(): boolean {
    return this.platform.browser;
  }

  get inline(): boolean {
    return this.options.inline === true;
  }

  get destroyed(): boolean {
    return this.destroying !== undefined;
  }

  /** Loads, checks and compiles the `.wasm` once; a failed load is tried again on the next call. */
  loadModule(): Promise<WebAssembly.Module> {
    if (this.destroyed) return Promise.reject(destroyedError());
    this.module ??= loadModule(this.options.wasm, this.platform, this.pin).catch((err: unknown) => {
      this.module = undefined;
      throw err;
    });
    return this.module;
  }

  /** A new instance for `role`; in inline mode, the runtime's one instance. */
  spawn(role: Role): Promise<Instance> {
    return this.inline ? this.slot('inline', 'work') : this.start(role);
  }

  /** A stateless call on the runtime's shared `work`-role instance. */
  call<K extends OpName>(op: K, args: OpArgs<K>, options?: CallOptions): Promise<OpResult<K>> {
    return this.on(this.inline ? 'inline' : 'helper', 'work', op, args, options);
  }

  /** A call on the `keys` instance, which holds every `LocalSigner` of the runtime. */
  keysCall<K extends OpName>(op: K, args: OpArgs<K>, options?: CallOptions): Promise<OpResult<K>> {
    return this.on(this.inline ? 'inline' : 'keys', 'keys', op, args, options);
  }

  /** The serialized `work` operations of one SDK. */
  openWork(): WorkChannel {
    if (this.destroyed) throw destroyedError();
    const channel = new WorkChannel(this, () => this.channels.delete(channel));
    this.channels.add(channel);
    return channel;
  }

  /**
   * One verification in an instance of its own, discarded afterwards. An abort rejects with the
   * signal's reason at once; a worker is terminated, an inline run is left to finish unheard.
   */
  async verify<K extends VerifyOp>(
    op: K,
    args: OpArgs<K>,
    options: VerifyCallOptions = {}
  ): Promise<OpResult<K>> {
    const { signal, onProgress } = options;
    signal?.throwIfAborted();
    const instance = await this.spawn('verify');
    try {
      signal?.throwIfAborted();
      const run = instance.call(op, args, { onProgress }) as Promise<OpResult<K>>;
      if (!signal) return await run;
      return await new Promise<OpResult<K>>((resolve, reject) => {
        const onAbort = () => {
          if (!this.inline)
            instance.kill(new WasmError('worker', 'the verification was cancelled'));
          reject(signal.reason);
        };
        signal.addEventListener('abort', onAbort, { once: true });
        void run.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
      });
    } finally {
      if (!this.inline) instance.kill(new WasmError('worker', 'the verification ended'));
    }
  }

  destroy(): Promise<void> {
    this.destroying ??= this.teardown();
    return this.destroying;
  }

  private async teardown(): Promise<void> {
    const gone = destroyedError();
    this.channels.forEach(channel => channel.close(gone));
    // Keys are zeroized in Rust and acknowledged before their worker ends (SDK spec §2).
    const holder = this.slots.get(this.inline ? 'inline' : 'keys');
    const keys = await holder?.catch(() => undefined);
    if (keys?.alive) await keys.call('destroy_all', []).catch(() => undefined);
    [...this.live].forEach(instance => instance.kill(gone));
    this.slots.clear();
  }

  private async on<K extends OpName>(
    slot: 'keys' | 'helper' | 'inline',
    role: Role,
    op: K,
    args: OpArgs<K>,
    options?: CallOptions
  ): Promise<OpResult<K>> {
    const instance = await this.slot(slot, role);
    return (await instance.call(op, args, options)) as OpResult<K>;
  }

  // A long-lived instance, started on first use and again after it dies.
  private slot(name: 'keys' | 'helper' | 'inline', role: Role): Promise<Instance> {
    if (this.destroyed) return Promise.reject(destroyedError());
    const existing = this.slots.get(name);
    if (!existing) return this.fill(name, role);
    return existing.then(
      instance =>
        instance.alive || name === 'inline' ? instance : this.refill(name, role, existing),
      () => this.refill(name, role, existing)
    );
  }

  private refill(
    name: 'keys' | 'helper' | 'inline',
    role: Role,
    previous: Promise<Instance>
  ): Promise<Instance> {
    const current = this.slots.get(name);
    return current && current !== previous ? current : this.fill(name, role);
  }

  private fill(name: 'keys' | 'helper' | 'inline', role: Role): Promise<Instance> {
    const next = name === 'inline' ? this.startInline() : this.start(role);
    this.slots.set(name, next);
    next.catch(() => {
      if (this.slots.get(name) === next) this.slots.delete(name);
    });
    return next;
  }

  private async start(role: Role): Promise<Instance> {
    const module = await this.loadModule();
    if (this.destroyed) throw destroyedError();
    let worker: WorkerLike;
    try {
      worker = this.options.workerFactory
        ? this.options.workerFactory(role)
        : this.platform.spawnWorker(role);
    } catch (err) {
      if (err instanceof WasmError) throw err;
      throw new WasmError('load', `cannot start a ${role} worker: ${messageOf(err)}`, {
        cause: err,
      });
    }
    try {
      return this.track(role, on => workerLink(worker, on), module);
    } catch (err) {
      try {
        void worker.terminate();
      } catch {
        // Not a worker at all: nothing to end.
      }
      throw err;
    }
  }

  private async startInline(): Promise<Instance> {
    const module = await this.loadModule();
    let inline;
    try {
      inline = await this.platform.loadInline();
    } catch (err) {
      if (err instanceof WasmError) throw err;
      throw new WasmError('load', `cannot load the inline instance: ${messageOf(err)}`, {
        cause: err,
      });
    }
    if (this.destroyed) throw destroyedError();
    const server = inline.createInlineServer();
    return this.track('inline', on => inlineLink(server, on), module);
  }

  private track(
    role: Role | 'inline',
    connect: ConstructorParameters<typeof Instance>[1],
    module: WebAssembly.Module
  ): Instance {
    const instance = new Instance(role, connect, module, ++this.generation, ended =>
      this.live.delete(ended)
    );
    if (instance.alive) this.live.add(instance);
    return instance;
  }
}
