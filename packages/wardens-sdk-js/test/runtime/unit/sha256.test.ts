import { createHash, randomBytes } from 'node:crypto';
import { WasmError } from '../../../src';
import { loadModule } from '../../../src/runtime/loader';
import type { Platform } from '../../../src/runtime/platform';
import { sha256, sha256Digest } from '../../../src/runtime/sha256';
import { bytesToHex } from '../../../src/utils/hex';
import { fakePlatform } from '../../helpers/fakeRuntime';
import { FAKE_SHA256, FAKE_WASM } from '../../helpers/runtimeEnv';

const text = (s: string) => new TextEncoder().encode(s);
const nodeSha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');

// FIPS 180-4 examples (NIST CSRC "SHA-256" example values) and the one-million-a vector.
const VECTORS: [string, Uint8Array, string][] = [
  ['empty', text(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['abc', text('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
  [
    '448 bits',
    text('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
  ],
  [
    '896 bits',
    text(
      'abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu'
    ),
    'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1',
  ],
  [
    'one million a',
    new Uint8Array(1_000_000).fill(0x61),
    'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
  ],
];

describe('vendored SHA-256', () => {
  it.each(VECTORS)('passes the FIPS 180-4 vector: %s', (_name, input, digest) => {
    expect(bytesToHex(sha256(input))).toBe(digest);
  });

  it('agrees with node:crypto at every padding boundary and on a module-sized input', () => {
    for (let n = 0; n <= 200; n++) {
      const input = randomBytes(n);
      expect(bytesToHex(sha256(input))).toBe(nodeSha(input));
    }
    const big = randomBytes(3 * 1024 * 1024 + 17);
    expect(bytesToHex(sha256(big))).toBe(nodeSha(big));
  });

  it('is what sha256Digest uses without crypto.subtle, and both agree', async () => {
    const input = randomBytes(1000);
    expect(await sha256Digest(input, null)).toBe(nodeSha(input));
    const digest = vi.fn(() => Promise.resolve(new Uint8Array(32).fill(0xaa).buffer));
    expect(await sha256Digest(input, { digest } as unknown as SubtleCrypto)).toBe('aa'.repeat(32));
    expect(digest).toHaveBeenCalledWith('SHA-256', input);
    expect(await sha256Digest(input, globalThis.crypto.subtle)).toBe(nodeSha(input));
  });
});

describe('loader', () => {
  const reads = (bytes: Uint8Array): Platform => ({
    ...fakePlatform(),
    readWasm: () => Promise.resolve(bytes),
  });

  it('compiles the bytes whose sha256 is the pin', async () => {
    const module = await loadModule(undefined, reads(FAKE_WASM.slice()), FAKE_SHA256);
    expect(module).toBeInstanceOf(WebAssembly.Module);
    await expect(
      loadModule(FAKE_WASM, reads(new Uint8Array()), FAKE_SHA256)
    ).resolves.toBeInstanceOf(WebAssembly.Module);
  });

  it('refuses other bytes, a corrupted module and a build without a pin', async () => {
    const corrupted = FAKE_WASM.slice();
    corrupted[7] ^= 1;
    for (const bytes of [corrupted, new Uint8Array([...FAKE_WASM, 0])]) {
      const err = (await loadModule(bytes, reads(bytes), FAKE_SHA256).catch(
        (e: unknown) => e
      )) as WasmError;
      expect(err).toBeInstanceOf(WasmError);
      expect(err.reason).toBe('integrity');
    }
    const none = (await loadModule(FAKE_WASM, reads(FAKE_WASM), null).catch(
      (e: unknown) => e
    )) as WasmError;
    expect(none.reason).toBe('integrity');
  });

  it('hashes its own copy, so the caller cannot change the bytes after the check', async () => {
    const bytes = FAKE_WASM.slice();
    const loading = loadModule(bytes, reads(new Uint8Array()), FAKE_SHA256);
    bytes.fill(0);
    await expect(loading).resolves.toBeInstanceOf(WebAssembly.Module);
  });

  it('maps unreadable and uncompilable bytes to WasmError load', async () => {
    const failing: Platform = {
      ...fakePlatform(),
      readWasm: () => Promise.reject(new Error('ENOENT')),
    };
    const unread = (await loadModule('missing.wasm', failing, FAKE_SHA256).catch(
      (e: unknown) => e
    )) as WasmError;
    expect(unread.reason).toBe('load');
    const junk = text('not wasm');
    const bad = (await loadModule(junk, reads(junk), nodeSha(junk)).catch(
      (e: unknown) => e
    )) as WasmError;
    expect(bad.reason).toBe('load');
  });
});
