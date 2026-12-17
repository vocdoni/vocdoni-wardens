import { Worker } from 'node:worker_threads';
import type * as Glue from '#wasm-glue';
import type { InlineModule, Platform } from '../../src/runtime/platform';
import type { FromInstance, ToInstance } from '../../src/runtime/protocol';
import { Runtime } from '../../src/runtime/runtime';
import { createServer } from '../../src/runtime/serve';
import type { RuntimeOptions, WorkerLike } from '../../src/runtime/types';
import * as fakeGlue from './fakeGlue';
import { FAKE_SHA256, FAKE_WASM, FAKE_WORKER } from './runtimeEnv';

/** A Node worker that logs what crosses it: posts, replies, ref/unref and termination. */
export interface SpyWorker extends WorkerLike {
  readonly role: string;
  readonly log: string[];
  readonly worker: Worker;
}

export const spyWorker = (path: string, role = 'work'): SpyWorker => {
  const worker = new Worker(path);
  const log: string[] = [];
  return {
    role,
    log,
    worker,
    postMessage(message: unknown, transfer: ArrayBuffer[]) {
      const m = message as ToInstance;
      log.push(m.type === 'call' ? `call:${m.op}` : m.type);
      worker.postMessage(message, transfer);
    },
    terminate() {
      log.push('terminate');
      return worker.terminate();
    },
    on(type: 'message' | 'error' | 'exit', listener: (value: unknown) => void) {
      worker.on(type, (value: unknown) => {
        if (type === 'message') log.push(`reply:${(value as FromInstance).type}`);
        listener(value);
      });
    },
    ref() {
      log.push('ref');
      worker.ref();
    },
    unref() {
      log.push('unref');
      worker.unref();
    },
  };
};

export const fakeInline: InlineModule = {
  createInlineServer: () => createServer(fakeGlue as unknown as typeof Glue),
};

/** A platform over the fake glue; `spawned` collects every worker it starts. */
export const fakePlatform = (spawned: SpyWorker[] = [], browser = false): Platform => ({
  browser,
  readWasm: () => Promise.resolve(FAKE_WASM.slice()),
  spawnWorker: role => {
    const worker = spyWorker(FAKE_WORKER, role);
    spawned.push(worker);
    return worker;
  },
  loadInline: () => Promise.resolve(fakeInline),
});

/** A runtime on the fake glue, pinned to the fake module. */
export const fakeRuntime = (
  options: RuntimeOptions = {},
  spawned: SpyWorker[] = [],
  browser = false
) => new Runtime(options, fakePlatform(spawned, browser), FAKE_SHA256);

export const liveFakeKeys = async (runtime: Runtime): Promise<number> =>
  (JSON.parse(await runtime.keysCall('versions', [])) as { liveKeys: number }).liveKeys;

/** Resolves on the next turns of the event loop, for replies in flight. */
export const tick = (ms = 0) => new Promise<void>(resolve => setTimeout(resolve, ms));

/** A promise and the function that settles it: an external signer the test pauses. */
export const gate = () => {
  let open!: () => void;
  const opened = new Promise<void>(resolve => {
    open = resolve;
  });
  return { opened, open };
};
