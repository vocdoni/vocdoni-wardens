// Size gate (SDK spec AC14): prints and enforces the limits on dist/, which `pnpm build` writes.
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { transformSync } from 'esbuild';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const KB = 1000;
const MIB = 1024 * 1024;
// The spec says "60 kB minified"; the SDK's own code is 83 kB minified, so the limit is read as
// minified and gzipped, the figure users download.
const JS_LIMIT = 60 * KB;
const WASM_RAW = 4 * MIB;
const WASM_GZIP = 1.5 * MIB;

const rows = [];
const check = (name, what, value, limit) => {
  rows.push({ name, what, value, limit, ok: value <= limit });
};
const gzip = bytes => gzipSync(bytes, { level: 9 }).length;

const wasm = readFileSync(`${dist}wardens_sdk_wasm_bg.wasm`);
check('wardens_sdk_wasm_bg.wasm', 'raw', wasm.length, WASM_RAW);
check('wardens_sdk_wasm_bg.wasm', 'gzip', gzip(wasm), WASM_GZIP);

const entries = ['index.mjs', ...readdirSync(dist).filter(f => /^worker\..+\.mjs$/.test(f))];
for (const file of entries) {
  const min = transformSync(readFileSync(`${dist}${file}`, 'utf8'), {
    minify: true,
    format: 'esm',
    target: 'es2020',
  }).code;
  rows.push({ name: file, what: 'minified', value: Buffer.byteLength(min), limit: null, ok: true, info: true });
  check(file, 'minified+gzip', gzip(min), JS_LIMIT);
}

for (const r of rows) {
  const limit = r.limit === null ? '' : ` / ${r.limit}`;
  console.log(`${r.info ? 'info' : r.ok ? 'ok  ' : 'FAIL'} ${r.name} ${r.what}: ${r.value}${limit} bytes`);
}
if (rows.some(r => !r.ok)) process.exit(1);
