// Size gate (SDK spec AC14): prints and enforces the limits on dist/, which `pnpm build` writes.
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { transformSync } from 'esbuild';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const KB = 1000;
const MIB = 1024 * 1024;
// Minified limits (ruling R33 amends AC14: the facade holds every service, 84 kB measured).
const INDEX_LIMIT = 100 * KB;
const WORKER_LIMIT = 60 * KB;
// S2 decision D11: election groups (`verify_group` in the browser) add about 345 kB raw.
const WASM_RAW = 4.5 * MIB;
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
  check(
    file,
    'minified',
    Buffer.byteLength(min),
    file === 'index.mjs' ? INDEX_LIMIT : WORKER_LIMIT
  );
  rows.push({
    name: file,
    what: 'minified+gzip',
    value: gzip(min),
    limit: null,
    ok: true,
    info: true,
  });
}

for (const r of rows) {
  const limit = r.limit === null ? '' : ` / ${r.limit}`;
  console.log(
    `${r.info ? 'info' : r.ok ? 'ok  ' : 'FAIL'} ${r.name} ${r.what}: ${r.value}${limit} bytes`
  );
}
if (rows.some(r => !r.ok)) process.exit(1);
