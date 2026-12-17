import { ReceiptError, parseReceipt } from '../../../src';
import { ID_A, ID_B } from '../../helpers/fakeHub';

describe('receipt files', () => {
  const receipt = { electionId: ID_A, pkgDigest: ID_B, paramsHex: '0a0b' };

  it('parses JSON text and objects, normalising hex', () => {
    expect(parseReceipt(JSON.stringify(receipt))).toEqual(receipt);
    expect(
      parseReceipt({
        electionId: `0x${ID_A.toUpperCase()}`,
        pkgDigest: ID_B,
        paramsHex: '0A0B',
        note: 1,
      })
    ).toEqual(receipt);
  });

  it('rejects anything that is not a full receipt', () => {
    const bad: unknown[] = [
      'not json',
      '[]',
      'null',
      42,
      { electionId: ID_A, pkgDigest: ID_B },
      { ...receipt, electionId: ID_A.slice(2) },
      { ...receipt, pkgDigest: 'zz'.repeat(32) },
      { ...receipt, paramsHex: 'abc' },
      { ...receipt, paramsHex: '' },
      { ...receipt, paramsHex: 12 },
    ];
    for (const value of bad) expect(() => parseReceipt(value)).toThrow(ReceiptError);
  });
});
