/**
 * BLAKE3 (hash and derive_key) for test fixtures only: the protocol's `H(tag, m)` is BLAKE3
 * derive_key with context `"vocdoni-wardens v1 " + tag`. Unoptimised; inputs of a few kB.
 */
const IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;
const DERIVE_KEY_CONTEXT = 32;
const DERIVE_KEY_MATERIAL = 64;
const BLOCK = 64;
const CHUNK = 1024;

const rotr = (x: number, n: number) => ((x >>> n) | (x << (32 - n))) >>> 0;

const g = (s: Uint32Array, a: number, b: number, c: number, d: number, x: number, y: number) => {
  s[a] = s[a] + s[b] + x;
  s[d] = rotr(s[d] ^ s[a], 16);
  s[c] = s[c] + s[d];
  s[b] = rotr(s[b] ^ s[c], 12);
  s[a] = s[a] + s[b] + y;
  s[d] = rotr(s[d] ^ s[a], 8);
  s[c] = s[c] + s[d];
  s[b] = rotr(s[b] ^ s[c], 7);
};

const compress = (
  cv: Uint32Array,
  block: Uint32Array,
  counter: number,
  len: number,
  flags: number
): Uint32Array => {
  const s = new Uint32Array([
    ...cv,
    IV[0],
    IV[1],
    IV[2],
    IV[3],
    counter >>> 0,
    Math.floor(counter / 2 ** 32),
    len,
    flags,
  ]);
  let m = block.slice();
  for (let round = 0; round < 7; round++) {
    g(s, 0, 4, 8, 12, m[0], m[1]);
    g(s, 1, 5, 9, 13, m[2], m[3]);
    g(s, 2, 6, 10, 14, m[4], m[5]);
    g(s, 3, 7, 11, 15, m[6], m[7]);
    g(s, 0, 5, 10, 15, m[8], m[9]);
    g(s, 1, 6, 11, 12, m[10], m[11]);
    g(s, 2, 7, 8, 13, m[12], m[13]);
    g(s, 3, 4, 9, 14, m[14], m[15]);
    m = Uint32Array.from(PERMUTATION, i => m[i]);
  }
  for (let i = 0; i < 8; i++) {
    s[i] ^= s[i + 8];
    s[i + 8] ^= cv[i];
  }
  return s;
};

const words = (bytes: Uint8Array): Uint32Array => {
  const padded = new Uint8Array(BLOCK);
  padded.set(bytes);
  const view = new DataView(padded.buffer);
  return Uint32Array.from({ length: 16 }, (_, i) => view.getUint32(4 * i, true));
};

interface Output {
  cv: Uint32Array;
  block: Uint32Array;
  counter: number;
  len: number;
  flags: number;
}

const chainingValue = (o: Output) => compress(o.cv, o.block, o.counter, o.len, o.flags).slice(0, 8);

// The last block of a chunk is left for its output, which the caller finalizes or chains.
const chunkOutput = (key: Uint32Array, chunk: Uint8Array, counter: number, flags: number) => {
  let cv = key;
  const blocks = Math.max(1, Math.ceil(chunk.length / BLOCK));
  for (let i = 0; i < blocks - 1; i++) {
    const start = i === 0 ? CHUNK_START : 0;
    const block = words(chunk.subarray(i * BLOCK, (i + 1) * BLOCK));
    cv = compress(cv, block, counter, BLOCK, flags | start).slice(0, 8);
  }
  const last = chunk.subarray((blocks - 1) * BLOCK);
  return {
    cv,
    block: words(last),
    counter,
    len: last.length,
    flags: flags | CHUNK_END | (blocks === 1 ? CHUNK_START : 0),
  };
};

const parent = (left: Uint32Array, right: Uint32Array, key: Uint32Array, flags: number) => ({
  cv: key,
  block: new Uint32Array([...left, ...right]),
  counter: 0,
  len: BLOCK,
  flags: flags | PARENT,
});

const hashWith = (key: Uint32Array, flags: number, input: Uint8Array): Uint8Array => {
  const chunks = Math.max(1, Math.ceil(input.length / CHUNK));
  const stack: Uint32Array[] = [];
  for (let i = 0; i < chunks - 1; i++) {
    let cv = chainingValue(chunkOutput(key, input.subarray(i * CHUNK, (i + 1) * CHUNK), i, flags));
    for (let total = i + 1; (total & 1) === 0; total >>= 1) {
      cv = chainingValue(parent(stack.pop() as Uint32Array, cv, key, flags));
    }
    stack.push(cv);
  }
  let out: Output = chunkOutput(key, input.subarray((chunks - 1) * CHUNK), chunks - 1, flags);
  while (stack.length > 0) out = parent(stack.pop() as Uint32Array, chainingValue(out), key, flags);
  const root = compress(out.cv, out.block, 0, out.len, out.flags | ROOT);
  const bytes = new Uint8Array(32);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(4 * i, root[i], true);
  return bytes;
};

const keyWords = (bytes: Uint8Array) => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, 32);
  return Uint32Array.from({ length: 8 }, (_, i) => view.getUint32(4 * i, true));
};

export const blake3 = (input: Uint8Array): Uint8Array => hashWith(Uint32Array.from(IV), 0, input);

export const deriveKey = (context: string, material: Uint8Array): Uint8Array => {
  const contextKey = hashWith(
    Uint32Array.from(IV),
    DERIVE_KEY_CONTEXT,
    new TextEncoder().encode(context)
  );
  return hashWith(keyWords(contextKey), DERIVE_KEY_MATERIAL, material);
};

/** The protocol's `H(tag, m)`. */
export const protocolHash = (tag: string, ...parts: Uint8Array[]): Uint8Array => {
  const material = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    material.set(p, at);
    at += p.length;
  }
  return deriveKey(`vocdoni-wardens v1 ${tag}`, material);
};
