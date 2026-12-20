/**
 * A stand-in for the wasm-bindgen glue, for runtime tests without a Rust build: the same exports,
 * scripted answers. Inputs choose misbehaviour: a trap, a plain-object error, a dying worker.
 */
import { createHash } from 'node:crypto';

type Bytes = Uint8Array;

const fail = (kind: string, reason: string, detail?: string): never => {
  throw { kind, reason, detail };
};
const trap = (): never => {
  throw new WebAssembly.RuntimeError('unreachable');
};
const wait = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

let started = false;
const live = new Set<SecretKey>();

export class TrustedSet {
  constructor(private readonly text: string) {}
  free(): void {}
  describe(): string {
    const count = this.text.split('\n').filter(line => line.trim()).length;
    return JSON.stringify({ count, sha256: createHash('sha256').update(this.text).digest('hex') });
  }
}

export class SecretKey {
  private alive = true;
  constructor(readonly extractable: boolean) {
    live.add(this);
  }
  free(): void {
    live.delete(this);
  }
  destroy(): void {
    this.alive = false;
    live.delete(this);
  }
  private check() {
    if (!this.alive) fail('signer', 'destroyed', 'the key was destroyed');
  }
  export_seed(): Bytes {
    this.check();
    if (!this.extractable) fail('signer', 'not_extractable', 'the key is not extractable');
    return new Uint8Array(32).fill(1);
  }
  public_key(): Bytes {
    this.check();
    return new Uint8Array(1952).fill(7);
  }
  sign_request(): Bytes {
    this.check();
    return new Uint8Array(3309).fill(9);
  }
}

export function initSync({ module }: { module: WebAssembly.Module }): unknown {
  if (!(module instanceof WebAssembly.Module)) throw new Error('not a WebAssembly.Module');
  started = true;
  return {};
}

/** `versions()` reports the live keys of this instance, for the tests of `destroy`. */
export function versions(): string {
  return JSON.stringify({ fake: true, started, liveKeys: live.size });
}
export function self_test(): string {
  return 'ok';
}
export function memory_bytes(): number {
  return 65536;
}
export function trusted_parse(text: string): TrustedSet {
  if (text.includes('trap')) trap();
  if (!text.trim()) fail('trustAnchor', 'empty', 'no warden is listed');
  return new TrustedSet(text);
}
export function key_generate(extractable: boolean): SecretKey {
  return new SecretKey(extractable);
}
export function key_from_seed(seed: Bytes, extractable: boolean): SecretKey {
  const ok = seed.length === 32;
  seed.fill(0);
  if (!ok) fail('invalidInput', 'seed', 'a seed is 32 bytes');
  return new SecretKey(extractable);
}
export function sign_request_check(): string {
  return JSON.stringify({ purpose: 'ballot', electionId: '00'.repeat(32) });
}
export function signing_message(_tag: string, body: Bytes): Bytes {
  return body.slice();
}
export function verify_signature(): void {}
/** 0xff traps; 0xfe ends the worker thread as a crash would. */
export function voter_id(pk: Bytes): string {
  if (pk[0] === 0xff) trap();
  if (pk[0] === 0xfe) process.exit(3);
  return 'ab'.repeat(32);
}
/** The test encoding of an `ApiError`: its JSON; anything else is not one. */
export function decode_api_error(bytes: Bytes): string {
  const text = new TextDecoder().decode(bytes);
  if (!text.startsWith('{')) fail('hubDecode', 'decode', 'not an ApiError');
  return text;
}
export function decode_wardens(): string {
  return JSON.stringify({ wardens: [] });
}
export function decode_election_state(): string {
  return fail('hubDecode', 'decode', 'not served by the fake');
}
export function decode_result(): string {
  return fail('hubDecode', 'decode', 'not served by the fake');
}
export function decode_package_status(): string {
  return fail('hubDecode', 'decode', 'not served by the fake');
}
export function receipt_check(json: string): string {
  return json;
}

/**
 * `?sleep=ms` spreads the run over 10 progress steps; a hub URL with `trap` traps. The report's
 * `paramsDigest` is the SHA-256 of the pinned params' hex, so tests can see what was pinned.
 */
export async function verify_election(
  hubUrl: string,
  electionId: string,
  trustedListText: string,
  trustSource: string,
  checkBallotProofs: boolean,
  receiptHex: string | null | undefined,
  expectedParamsHex: string | null | undefined,
  onProgress: ((progress: unknown) => void) | undefined
): Promise<unknown> {
  const sleep = Number(new URL(hubUrl).searchParams.get('sleep') ?? 0);
  for (let done = 1; done <= 10; done++) {
    await wait(sleep / 10);
    onProgress?.({ phase: 'batches', batchesDone: done, batchesTotal: 10, proofsChecked: 0 });
  }
  if (hubUrl.includes('trap')) trap();
  const sha = (text: string) => createHash('sha256').update(text).digest('hex');
  return {
    verdict: 'verified',
    hubUrl,
    electionId,
    paramsDigest: expectedParamsHex ? sha(expectedParamsHex) : null,
    manifestHead: null,
    state: 'finished',
    tally: ['1'],
    consistency: 'consistent',
    excludedCount: 0,
    partials: 0,
    countedCount: 1,
    checkKind: checkBallotProofs ? 'fullWithProofs' : 'full',
    ballotProofsChecked: checkBallotProofs,
    bodiesBoundByFreeze: true,
    warnings: checkBallotProofs ? [] : ['ballot proofs not checked'],
    receipt: receiptHex
      ? {
          pkgDigest: receiptHex,
          logged: true,
          batchNo: 0,
          position: 0,
          voterId: null,
          finalForVoter: true,
          excluded: false,
          counted: true,
          pinned: Boolean(expectedParamsHex),
          countedIndex: null,
          countedTotal: null,
        }
      : null,
    trustSource,
    trustListSha256: trustSource === 'hub' ? null : sha(trustedListText),
    bytesReceived: 1,
    error: null,
    errorCode: null,
  };
}
export async function check_receipt(
  hubUrl: string,
  electionId: string,
  pkgDigest: string,
  trustedListText: string,
  trustSource: string,
  expectedParamsHex: string
): Promise<unknown> {
  const report = (await verify_election(
    hubUrl,
    electionId,
    trustedListText,
    trustSource,
    false,
    pkgDigest,
    expectedParamsHex,
    undefined
  )) as Record<string, unknown>;
  return { ...report, checkKind: 'light' };
}
export function verify_election_bytes(): Promise<unknown> {
  return Promise.reject({ kind: 'internal', reason: 'fake' });
}
