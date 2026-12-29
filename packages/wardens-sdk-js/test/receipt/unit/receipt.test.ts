import { ReceiptError, parseReceipt, serializeReceipt, type Receipt } from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { fakeRuntime } from '../../helpers/fakeRuntime';
import { realRuntime } from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';
import { VERIFIED } from '../../helpers/verifiedFixture';

const receipt: Receipt = {
  electionId: VERIFIED.electionId,
  pkgDigest: VERIFIED.counted,
  paramsHex: VERIFIED.paramsHex,
};

describe('receipt files', () => {
  // The shape is refused before any WASM call, so the fake runtime is enough here.
  it('refuses anything but exactly three lowercase hex keys', async () => {
    const runtime = fakeRuntime();
    const bad: unknown[] = [
      'not json',
      '[]',
      'null',
      '42',
      { electionId: receipt.electionId, pkgDigest: receipt.pkgDigest },
      { ...receipt, note: 1 },
      { ...receipt, electionId: receipt.electionId.toUpperCase() },
      { ...receipt, electionId: `0x${receipt.electionId}` },
      { ...receipt, pkgDigest: receipt.pkgDigest.slice(2) },
      { ...receipt, pkgDigest: 'zz'.repeat(32) },
      { ...receipt, paramsHex: 'abc' },
      { ...receipt, paramsHex: '' },
      { ...receipt, paramsHex: 12 },
    ];
    try {
      for (const value of bad) {
        const text = typeof value === 'string' ? value : JSON.stringify(value);
        await expect(parseReceipt(text, { runtime }), text).rejects.toBeInstanceOf(ReceiptError);
      }
      await expect(parseReceipt(receipt as unknown as string, { runtime })).rejects.toBeInstanceOf(
        ReceiptError
      );
    } finally {
      await runtime.destroy();
    }
  });

  it('serializes exactly the three keys, and refuses a malformed receipt', () => {
    const written = JSON.parse(serializeReceipt(receipt)) as Receipt;
    expect(written).toEqual(receipt);
    expect(Object.keys(written)).toEqual(['electionId', 'pkgDigest', 'paramsHex']);
    for (const bad of [{ ...receipt, electionId: 'ab' }, { ...receipt, note: 1 } as Receipt]) {
      expect(() => serializeReceipt(bad)).toThrow(ReceiptError);
    }
  });

  describe.skipIf(!REAL)('with the real WASM', () => {
    let runtime: Runtime;
    beforeAll(() => {
      runtime = realRuntime();
    });
    afterAll(async () => {
      await runtime?.destroy();
    });

    it('parses a receipt whose params decode and name its election', async () => {
      const text = serializeReceipt(receipt);
      await expect(parseReceipt(text, { runtime })).resolves.toEqual(receipt);
    });

    it("refuses params that do not decode, or that are another election's", async () => {
      const other = { ...receipt, electionId: 'ab'.repeat(32) };
      const cut = { ...receipt, paramsHex: receipt.paramsHex.slice(0, -2) };
      for (const bad of [other, cut]) {
        const err = (await parseReceipt(JSON.stringify(bad), { runtime }).catch(
          (e: unknown) => e
        )) as ReceiptError;
        expect(err).toBeInstanceOf(ReceiptError);
        expect(err.reason).toBe('receipt');
      }
    });
  });
});
