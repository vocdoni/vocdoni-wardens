import { WasmError } from '../errors';
import type { InlineModule } from './platform';
import type { WorkerLike } from './types';

const none = (what: string): never => {
  throw new WasmError(
    'load',
    `a source build has no default ${what}: pass runtime.wasm and runtime.workerFactory`
  );
};

/**
 * Where a browser finds the shipped files. Source builds have none; the rollup build swaps in
 * browserAssets.dist.ts, whose literal URLs bundlers recognize and emit as assets.
 */
export const browserAssets = {
  wasm: (): URL => none('wasm file'),
  worker: (): WorkerLike => none('worker'),
  inline: (): Promise<InlineModule> => Promise.resolve().then(() => none('inline instance')),
};
