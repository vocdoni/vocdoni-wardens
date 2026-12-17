import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import dts from 'rollup-plugin-dts';
import esbuild from 'rollup-plugin-esbuild';
import { readManifest } from './scripts/wasm-manifest.mjs';

const manifest = readManifest();
if (!manifest) {
  throw new Error('no wasm/manifest.json: build the wasm first (scripts/sdk-wasm-build.sh)');
}

const src = path => fileURLToPath(new URL(path, import.meta.url));
// The production pin: the only sha256 the shipped loader accepts.
const define = { __WARDENS_WASM_SHA256__: JSON.stringify(manifest.sha256) };

// The package's `#platform` and `#wasm-glue` imports, and the files that differ in dist.
const resolve = platform => ({
  name: 'wardens-resolve',
  resolveId(id, importer) {
    if (id === '#platform') return src(`src/runtime/platform.${platform}.ts`);
    if (id === '#wasm-glue') return manifest.glue;
    if (id === './browserAssets' && importer?.endsWith('platform.browser.ts')) {
      return src('src/runtime/browserAssets.dist.ts');
    }
    if (id === './inline' && importer?.endsWith('platform.node.ts')) {
      return { id: './inline.mjs', external: true };
    }
    return null;
  },
});

const shipWasm = {
  name: 'wardens-wasm',
  generateBundle() {
    this.emitFile({
      type: 'asset',
      fileName: 'wardens_sdk_wasm_bg.wasm',
      source: readFileSync(manifest.wasm),
    });
  },
};

const plugins = (platform, ...more) => [
  resolve(platform),
  esbuild({ target: 'es2020', define }),
  ...more,
];
const external = [/^node:/];

// The package is `"type": "module"`, so the CommonJS builds are `.cjs`.
const both = name => [
  { file: `dist/${name}.mjs`, format: 'es', sourcemap: true },
  { file: `dist/${name}.cjs`, format: 'cjs', sourcemap: true },
];
const esm = name => [{ file: `dist/${name}.mjs`, format: 'es', sourcemap: true }];

const types = (input, name) => ({
  input,
  plugins: [resolve('browser'), dts()],
  external,
  output: [
    { file: `dist/${name}.d.ts`, format: 'es' },
    { file: `dist/${name}.d.cts`, format: 'es' },
  ],
});

export default [
  // The SDK: `browser` and `default` conditions, and `node` with the worker_threads host.
  { input: 'src/index.ts', plugins: plugins('browser', shipWasm), external, output: both('index') },
  { input: 'src/index.ts', plugins: plugins('node'), external, output: both('index.node') },
  // Self-contained worker entries with the wasm-bindgen glue, and the inline instance.
  { input: 'src/runtime/worker.browser.ts', plugins: plugins('browser'), output: esm('worker.browser') },
  { input: 'src/runtime/worker.node.ts', plugins: plugins('node'), external, output: esm('worker.node') },
  { input: 'src/runtime/inline.ts', plugins: plugins('browser'), output: esm('inline') },
  // U0's verifier worker entry, deprecated.
  { input: 'src/worker.ts', plugins: plugins('browser'), output: both('verifier-worker') },
  types('src/index.ts', 'index'),
  types('src/worker.ts', 'verifier-worker'),
];
