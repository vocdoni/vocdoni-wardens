// Writes <dir>/manifest.json for a wasm-bindgen output: the .wasm's sha256 and size, the protocol
// versions it speaks and its self test. Usage: sdk-wasm-manifest.mjs <dir> <variant> <wasm-bindgen>
import { createHash } from 'node:crypto';
import { readFileSync, statSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [dir, variant, wasmBindgen] = process.argv.slice(2);
const file = 'wardens_sdk_wasm_bg.wasm';
const bytes = readFileSync(`${dir}/${file}`);

const glue = await import(pathToFileURL(`${dir}/wardens_sdk_wasm.js`).href);
glue.initSync({ module: bytes });
const selfTest = glue.self_test();
if (selfTest !== 'ok') throw new Error(`${variant}: self_test returned ${selfTest}`);
// The hook is the one export that tells the two builds apart; the variant must match it.
const hooked = typeof glue.envelope_ciphertexts === 'function';
if (hooked !== (variant === 'test-hooks')) throw new Error(`${variant}: envelope_ciphertexts export is ${hooked}`);
const { protocolVersion, paramsVersion, packageVersion, envelopeVersion, policyVersion, proofSuite } = JSON.parse(
  glue.versions()
);

const manifest = {
  file,
  sha256: createHash('sha256').update(bytes).digest('hex'),
  size: statSync(`${dir}/${file}`).size,
  variant,
  versions: { protocolVersion, paramsVersion, packageVersion, envelopeVersion, policyVersion, proofSuite },
  wasmBindgen,
  selfTest,
};
writeFileSync(`${dir}/manifest.json`, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`${variant}: ${file} ${manifest.sha256} (${manifest.size} bytes)`);
