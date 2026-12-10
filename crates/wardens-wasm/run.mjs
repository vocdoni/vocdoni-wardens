// Node (V8, one thread) timing of the wasm-bindgen ballot prover:
//   node run.mjs <pkg .js> <fixture dir> [runs]
// Run in a fresh process: call 1 is cold (per-election setup included), calls 2..runs warm.
// Writes <dir>/proof.bin (last proof); prints one JSON line per call, then a summary line.
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const [pkgPath, dir, runsArg = '3'] = process.argv.slice(2);
const runs = Number(runsArg);
if (!pkgPath || !dir || !(runs >= 1)) {
  console.error('usage: node run.mjs <wasm-bindgen nodejs pkg .js> <fixture dir> [runs >= 1]');
  process.exit(2);
}
const now = () => performance.now();
const t0 = now();
const { prove_timed, memory_bytes } = createRequire(import.meta.url)(pkgPath);
const loadMs = now() - t0;
const read = (name) => readFileSync(join(dir, name));
const [policy, pkg, witness] = ['policy.bin', 'package.bin', 'witness.bin'].map(read);
const weight = BigInt(read('weight.txt').toString().trim());

const walls = [];
let last;
for (let run = 1; run <= runs; run++) {
  const start = now();
  // The prover zeroes the witness array it is given.
  const out = prove_timed(policy, pkg, Uint8Array.from(witness), weight, now);
  const wall = now() - start;
  walls.push(wall);
  last = out.proof;
  const kind = run === 1 ? 'cold' : 'warm';
  console.log(`{"target":"wasm","run":${run},"kind":"${kind}","wall_ms":${wall.toFixed(1)},` +
    `"mem_bytes":${memory_bytes()},"timings":${out.timings}}`);
}
writeFileSync(join(dir, 'proof.bin'), last);
const warm = walls.slice(1);
const warmMs = warm.length ? warm.reduce((a, b) => a + b, 0) / warm.length : null;
console.log(JSON.stringify({
  cold_ms: Number(walls[0].toFixed(1)),
  warm_ms: warmMs === null ? null : Number(warmMs.toFixed(1)),
  proof_bytes: last.length,
  mem_bytes: memory_bytes(),
  load_ms: Number(loadMs.toFixed(1)),
}));
