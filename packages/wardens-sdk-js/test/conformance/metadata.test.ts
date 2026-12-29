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
  modeOfLayout,
  openMetadata,
  type MetadataLayout,
} from '../../src';
import type { Runtime } from '../../src/runtime/runtime';
import { hexToBytes } from '../../src/utils/hex';
import { REAL } from '../helpers/runtimeEnv';
import { realRuntime } from './support';

/** One election per layout: its description, policy, ballots, lane tally and reading. */
interface MetadataVector {
  docHex: string;
  nonce: string;
  electionId: string;
  paramsHex: string;
  policyHex: string;
  layout: MetadataLayout;
  /** `wardens_ballot::mode::BallotMode` as serde writes it. */
  mode: Record<string, number | boolean>;
  answers: number[][];
  votes: number[][];
  tally: number[];
  counted: number;
  decoded: {
    kind: string;
    blank: boolean;
    consistent: boolean;
    options: { value: number; share: number | null; notApproved: number | null }[];
  };
}

interface Vectors {
  metadata: MetadataVector[];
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

const snake = (key: string) => key.replace(/[A-Z]/g, c => `_${c.toLowerCase()}`);

describe('the ballot mode of each layout', () => {
  it.each(v.metadata.map(m => [m.layout.kind, m] as const))(
    '%s: modeOfLayout is the Rust mode_of, field for field',
    (_kind, m) => {
      const mode = modeOfLayout(m.layout);
      expect(
        Object.fromEntries(
          Object.entries(mode).map(([k, x]) => [snake(k), typeof x === 'bigint' ? Number(x) : x])
        )
      ).toEqual(m.mode);
    }
  );

  it('refuses a layout that breaks its own bounds', () => {
    const opts = (n: number) =>
      Array.from({ length: n }, (_, i) => ({ title: `${i}`, description: '' }));
    for (const bad of [
      { type: 'single' as const, options: opts(1) },
      { type: 'single' as const, options: opts(13) },
      { type: 'multiple' as const, options: opts(3), min: 0, max: 0 },
      { type: 'multiple' as const, options: opts(3), min: 3, max: 2 },
      { type: 'multiple' as const, options: opts(3), min: 0, max: 4 },
      { type: 'ranked' as const, options: opts(13) },
      { type: 'yesno' as const, statements: opts(1) },
      { type: 'yesno' as const, statements: opts(65) },
    ]) {
      expect(() => modeOfLayout(bad), JSON.stringify(bad).slice(0, 60)).toThrow(
        expect.objectContaining({ name: 'InvalidInputError', reason: 'layout' })
      );
    }
    expect(modeOfLayout({ type: 'yesno', statements: opts(64) }).numFields).toBe(64);
  });
});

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
  const cases = v.metadata.map(m => [m.layout.kind, m] as const);

  it.each(cases)('%s: binds the document to the election and its policy', async (_kind, m) => {
    const doc = hexToBytes(m.docHex);
    const policy = hexToBytes(m.policyHex);
    expect(await metadataNonce(doc, opts)).toBe(m.nonce);
    const open = await openMetadata(doc, m.paramsHex, policy, m.electionId, opts);
    expect(open.layout).toEqual(m.layout);
    expect(open.policy).toEqual(policy);
    const edited = doc.slice();
    edited[30] ^= 1;
    await expect(
      openMetadata(edited, m.paramsHex, policy, m.electionId, opts)
    ).rejects.toMatchObject({ reason: 'metadata_mismatch' });
    // Another layout's policy: its params are another election's.
    const other = v.metadata.find(o => o !== m) as MetadataVector;
    await expect(
      openMetadata(doc, m.paramsHex, hexToBytes(other.policyHex), m.electionId, opts)
    ).rejects.toMatchObject({ name: 'VerificationError', reason: 'policy' });
  });

  it.each(cases)('%s: encodes each answer and reads the lane tally', async (_kind, m) => {
    const doc = await openMetadata(
      hexToBytes(m.docHex),
      m.paramsHex,
      hexToBytes(m.policyHex),
      m.electionId,
      opts
    );
    for (const [i, answer] of m.answers.entries()) {
      expect(await encodeAnswers(doc, answer, opts)).toEqual(m.votes[i].map(BigInt));
    }
    const read = await decodeTally(doc, m.tally.map(BigInt), m.counted, opts);
    expect({
      ...read,
      options: read.options.map(o => ({
        value: Number(o.value),
        share: o.share,
        notApproved: o.notApproved === null ? null : Number(o.notApproved),
      })),
    }).toEqual(m.decoded);
  });

  it('reads a tally only with the params a check authenticated, when asked to', async () => {
    const m = v.metadata[0];
    const doc = await openMetadata(
      hexToBytes(m.docHex),
      m.paramsHex,
      hexToBytes(m.policyHex),
      m.electionId,
      opts
    );
    // The receipt code vector is of these params: its digest is theirs.
    const paramsDigest = v.receiptCode.paramsDigest;
    const read = await decodeTally(doc, m.tally.map(BigInt), m.counted, { ...opts, paramsDigest });
    expect(read.consistent).toBe(true);
    await expect(
      decodeTally(doc, m.tally.map(BigInt), m.counted, { ...opts, paramsDigest: 'ab'.repeat(32) })
    ).rejects.toMatchObject({ name: 'VerificationError', reason: 'params_mismatch' });
  });

  it('encodes and decodes the verification code', async () => {
    const r = v.receiptCode;
    expect(isReceiptCode(` ${r.code}\n`)).toBe(true);
    expect(
      await encodeReceiptCode(
        { electionId: r.electionId, pkgDigest: r.pkgDigest, paramsHex: v.metadata[0].paramsHex },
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
