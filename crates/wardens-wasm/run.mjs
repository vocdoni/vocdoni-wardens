// Node (V8) runner for the wasm-bindgen prover: node run.mjs <pkg.js> [shape] [runs]
import { createRequire } from 'node:module';

const [pkgPath, shape = 'target', runs = '3'] = process.argv.slice(2);
if (!pkgPath) {
  console.error('usage: node run.mjs <path to wasm-bindgen nodejs pkg .js> [shape] [runs]');
  process.exit(2);
}
const { prove_benchmark } = createRequire(import.meta.url)(pkgPath);
for (let i = 0; i < Number(runs); i++) {
  console.log(`wasm ${prove_benchmark(shape)}`);
}
