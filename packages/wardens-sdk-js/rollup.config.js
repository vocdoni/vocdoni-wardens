import dts from 'rollup-plugin-dts';
import esbuild from 'rollup-plugin-esbuild';

// The package is `"type": "module"`, so the CommonJS build must be `.cjs`.
const outputs = name => [
  { file: `dist/${name}.cjs`, format: 'cjs', sourcemap: true },
  { file: `dist/${name}.mjs`, format: 'es', sourcemap: true },
];

const types = name => [
  { file: `dist/${name}.d.ts`, format: 'es' },
  { file: `dist/${name}.d.cts`, format: 'es' },
];

// Two entries: the SDK, and the Web Worker side of the verifier (`@vocdoni/wardens-sdk/worker`).
const entries = { index: 'src/index.ts', worker: 'src/worker.ts' };

export default Object.entries(entries).flatMap(([name, input]) => [
  { input, plugins: [esbuild({ target: 'es2020' })], output: outputs(name) },
  { input, plugins: [dts()], output: types(name) },
]);
