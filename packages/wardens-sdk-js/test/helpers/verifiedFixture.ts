import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ADMISSION_ERROR_CODES, HUB_ERROR_CODES } from '../../src/protocol/codes';

/**
 * The verified census election the wasm crate's tests replay (recorded from a real hub and
 * wardens): its `/v1` answers by path, its trusted list and two logged digests.
 */
const dir = fileURLToPath(
  new URL('../../../../crates/wardens-sdk-wasm/tests/fixtures/', import.meta.url)
);

const meta = JSON.parse(readFileSync(`${dir}verified.json`, 'utf8')) as {
  electionId: string;
  paramsHex: string;
  /** As published and as verified: the election's packed lanes. */
  tally: string[];
  counted: string;
  superseded: string;
  trusted: string;
};

const varint = (bytes: Uint8Array, at: { o: number }): number => {
  let value = 0;
  let scale = 1;
  for (;;) {
    const b = bytes[at.o++];
    value += (b & 0x7f) * scale;
    scale *= 128;
    if (!(b & 0x80)) return value;
  }
};

// `wardens_sdk::Transcript`: a version byte, then a map of path to (status, body).
const decodeTranscript = (bytes: Uint8Array): Map<string, Uint8Array> => {
  const at = { o: 1 };
  const routes = new Map<string, Uint8Array>();
  const n = varint(bytes, at);
  for (let i = 0; i < n; i++) {
    const len = varint(bytes, at);
    const path = new TextDecoder().decode(bytes.subarray(at.o, at.o + len));
    at.o += len;
    varint(bytes, at);
    const size = varint(bytes, at);
    routes.set(path, bytes.slice(at.o, at.o + size));
    at.o += size;
  }
  return routes;
};

export const VERIFIED = {
  ...meta,
  routes: decodeTranscript(new Uint8Array(readFileSync(`${dir}verified.transcript`))),
  /** Its params' window (unix seconds); ballots are built inside it. */
  start: 1797947282,
  end: 1797947882,
  /** `counted` is position 0 of batch 1, `superseded` position 0 of batch 0. */
  countedBatch: 1,
  supersededBatch: 0,
  /** Where `organizer_sig` (3,309 bytes) starts in `GET /v1/elections/{id}`. */
  organizerSigAt: 2208,
};

export const electionPath = `/v1/elections/${VERIFIED.electionId}`;

/** A copy of `bytes` with byte `at` flipped. */
export const flip = (bytes: Uint8Array, at: number): Uint8Array => {
  const out = bytes.slice();
  out[at] ^= 0x01;
  return out;
};

const encodeVarint = (value: number | bigint): number[] => {
  let v = BigInt(value);
  const out: number[] = [];
  do {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    out.push(v > 0n ? b | 0x80 : b);
  } while (v > 0n);
  return out;
};

/** A postcard `wire::ApiError`; a `CastAtBehind` entry carries its `min`. */
export const apiError = (
  code: (typeof HUB_ERROR_CODES)[number],
  detail = '',
  batchErrors: {
    position: number;
    error: (typeof ADMISSION_ERROR_CODES)[number];
    min?: number;
  }[] = []
): Uint8Array => {
  const text = [...new TextEncoder().encode(detail)];
  const entries = batchErrors.flatMap(e => [
    ...encodeVarint(e.position),
    ...encodeVarint(ADMISSION_ERROR_CODES.indexOf(e.error)),
    ...(e.error === 'CastAtBehind' ? encodeVarint(e.min ?? 0) : []),
  ]);
  return new Uint8Array([
    ...encodeVarint(HUB_ERROR_CODES.indexOf(code)),
    ...encodeVarint(text.length),
    ...text,
    ...encodeVarint(batchErrors.length),
    ...entries,
  ]);
};

/** A postcard `wire::PackageStatus`. */
export const packageStatus = (
  fate:
    | { fate: 'unknown' }
    | { fate: 'logged'; batchNo: number; position: number }
    | { fate: 'quarantined'; nackedBy: number[] }
    | { fate: 'rejected'; index: number }
): Uint8Array => {
  switch (fate.fate) {
    case 'unknown':
      return new Uint8Array([0]);
    case 'logged':
      return new Uint8Array([1, ...encodeVarint(fate.batchNo), ...encodeVarint(fate.position)]);
    case 'quarantined':
      return new Uint8Array([2, ...encodeVarint(fate.nackedBy.length), ...fate.nackedBy]);
    case 'rejected':
      return new Uint8Array([3, fate.index, 0]);
  }
};

/** A postcard `wire::SubmitResponse` of one envelope's outcome. */
export const submitResponse = (
  outcome:
    | { outcome: 'queued'; seq: number }
    | { outcome: 'alreadyLogged'; batchNo: number; position: number }
    | { outcome: 'refused'; error: (typeof ADMISSION_ERROR_CODES)[number]; min?: number }
): Uint8Array => {
  switch (outcome.outcome) {
    case 'queued':
      return new Uint8Array([1, 0, ...encodeVarint(outcome.seq)]);
    case 'alreadyLogged':
      return new Uint8Array([
        1,
        2,
        ...encodeVarint(outcome.batchNo),
        ...encodeVarint(outcome.position),
      ]);
    case 'refused':
      return new Uint8Array([
        1,
        3,
        ...encodeVarint(ADMISSION_ERROR_CODES.indexOf(outcome.error)),
        ...(outcome.error === 'CastAtBehind' ? encodeVarint(outcome.min ?? 0) : []),
      ]);
  }
};

/**
 * A `BatchDigestsResponse` built from a served `GET /batches/{n}/packages`: its log entry,
 * `digests` (hex) and its body addresses, as `GET /batches/{n}/digests` serves them.
 */
export const digestsFromBatch = (batchPackages: Uint8Array, digests: string[]): Uint8Array => {
  const at = { o: 0 };
  varint(batchPackages, at); // entry.batch_no
  at.o += 64; // prev_head, d_b
  varint(batchPackages, at); // k
  at.o += 32; // cert.election_id
  varint(batchPackages, at);
  at.o += 64;
  varint(batchPackages, at);
  const acks = varint(batchPackages, at);
  for (let i = 0; i < acks; i++) {
    at.o += 32;
    varint(batchPackages, at);
    at.o += 64;
    varint(batchPackages, at);
    at.o += 1; // index
    const sig = varint(batchPackages, at);
    at.o += sig;
  }
  const entry = batchPackages.subarray(0, at.o + 32); // ... log_head
  const hex = digests.flatMap(d => [...Buffer.from(d, 'hex')]);
  // `body_hashes` ends the packages response: one address per envelope.
  const n = encodeVarint(digests.length);
  const bodies = batchPackages.subarray(batchPackages.length - n.length - 32 * digests.length);
  return new Uint8Array([...entry, ...n, ...hex, ...bodies]);
};

// The recording predates `GET /batches/{n}/digests`; batch 1 holds the counted package alone.
VERIFIED.routes.set(
  `${electionPath}/batches/1/digests`,
  digestsFromBatch(VERIFIED.routes.get(`${electionPath}/batches/1/packages`) as Uint8Array, [
    VERIFIED.counted,
  ])
);
