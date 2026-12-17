/**
 * The description, ballot, verification-code and gate vectors of `wardens-sdk`
 * (`tests/metadata_vectors.rs` writes `test/fixtures/metadata-vectors.json`), reproduced through
 * the SDK on the shipped WASM.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  decodeReceiptCode,
  decodeTally,
  encodeAnswers,
  encodeReceiptCode,
  isReceiptCode,
  metadataNonce,
  openMetadata,
} from '../../src';
import type { Runtime } from '../../src/runtime/runtime';
import { hexToBytes } from '../../src/utils/hex';
import { REAL } from '../helpers/runtimeEnv';
import { realRuntime } from './support';

interface Vectors {
  metadata: {
    docHex: string;
    nonce: string;
    electionId: string;
    layout: { numFields: number; maxValue: number; questions: { kind: string }[] };
    answers: number[][];
    votes: number[];
    tally: number[];
    counted: number;
    paramsHex: string;
    decoded: {
      kind: string;
      options: { value: number; share: number | null }[];
      consistent: boolean;
    }[];
  };
  receiptCode: { electionId: string; pkgDigest: string; paramsDigest: string; code: string };
  gateInvitations: {
    electionId: string;
    invitations: { email: string; seed: string }[];
    body: string;
  };
}

const v = JSON.parse(
  readFileSync(fileURLToPath(new URL('../fixtures/metadata-vectors.json', import.meta.url)), 'utf8')
) as Vectors;

describe.skipIf(!REAL)('description and verification-code vectors', () => {
  let runtime: Runtime;
  const opts = {
    get runtime() {
      return runtime;
    },
  };
  beforeAll(() => {
    runtime = realRuntime();
  });
  afterAll(() => runtime?.destroy());
  const doc = hexToBytes(v.metadata.docHex);

  it('binds the document to the election id through the nonce', async () => {
    expect(await metadataNonce(doc, opts)).toBe(v.metadata.nonce);
    const open = await openMetadata(doc, v.metadata.paramsHex, v.metadata.electionId, opts);
    expect(open.layout.numFields).toBe(v.metadata.layout.numFields);
    expect(open.layout.questions.map(q => q.type)).toEqual(
      v.metadata.layout.questions.map(q => q.kind)
    );
    const edited = doc.slice();
    edited[30] ^= 1;
    await expect(
      openMetadata(edited, v.metadata.paramsHex, v.metadata.electionId, opts)
    ).rejects.toMatchObject({ reason: 'metadata_mismatch' });
  });

  it('encodes the ballot and reads the tally by question', async () => {
    expect(await encodeAnswers(doc, v.metadata.answers, opts)).toEqual(
      v.metadata.votes.map(BigInt)
    );
    const read = await decodeTally(
      doc,
      v.metadata.paramsHex,
      v.metadata.tally.map(BigInt),
      v.metadata.counted,
      opts
    );
    expect(
      read.map(q => ({
        kind: q.type,
        consistent: q.consistent,
        options: q.options.map(o => ({ value: Number(o.value), share: o.share })),
      }))
    ).toEqual(
      v.metadata.decoded.map(q => ({ kind: q.kind, consistent: q.consistent, options: q.options }))
    );
  });

  it('encodes and decodes the verification code', async () => {
    const r = v.receiptCode;
    expect(isReceiptCode(` ${r.code}\n`)).toBe(true);
    expect(
      await encodeReceiptCode(
        { electionId: r.electionId, pkgDigest: r.pkgDigest, paramsHex: v.metadata.paramsHex },
        opts
      )
    ).toBe(r.code);
    expect(await decodeReceiptCode(r.code, opts)).toEqual({
      electionId: r.electionId,
      pkgDigest: r.pkgDigest,
      paramsDigest: r.paramsDigest,
    });
    await expect(decodeReceiptCode(`${r.code.slice(0, 129)}=`, opts)).rejects.toMatchObject({
      reason: 'receipt_code',
    });
  });

  it('builds the gate invitation body', async () => {
    const g = v.gateInvitations;
    const s = JSON.parse(
      await runtime.call('gate_invitations_signing', [g.electionId, JSON.stringify(g.invitations)])
    ) as { body: string; purpose: string };
    expect(s).toMatchObject({ body: g.body, purpose: 'gate-invitations' });
  });
});
