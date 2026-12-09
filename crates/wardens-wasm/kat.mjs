// Lattice and package known answers under wasm32, against the native vectors:
//   node kat.mjs <wasm-bindgen nodejs pkg .js>
// Prints `lattice kat <result>`; exits 1 unless the result is `ok`.
import { createRequire } from 'node:module';

const [pkgPath] = process.argv.slice(2);
if (!pkgPath) {
  console.error('usage: node kat.mjs <wasm-bindgen nodejs pkg .js>');
  process.exit(2);
}
const { lattice_kat } = createRequire(import.meta.url)(pkgPath);
const result = lattice_kat();
console.log(`lattice kat ${result}`);
process.exit(result === 'ok' ? 0 : 1);
