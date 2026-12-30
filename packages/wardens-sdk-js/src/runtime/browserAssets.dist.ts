import type { InlineModule } from './platform';
import type { WorkerLike } from './types';

// The shipped files next to dist/index.mjs, written so that Vite and webpack emit them.
export const browserAssets = {
  wasm: (): URL => new URL('./wardens_sdk_wasm_bg.wasm', import.meta.url),
  worker: (): WorkerLike =>
    new Worker(new URL('./worker.browser.mjs', import.meta.url), { type: 'module' }),
  inline: (): Promise<InlineModule> =>
    import(
      /* webpackIgnore: true */ /* @vite-ignore */ new URL('./inline.mjs', import.meta.url).href
    ) as Promise<InlineModule>,
};
