import { InvalidInputError, ReceiptError } from '../errors';
import { normalizeHex, normalizeId } from '../utils/hex';

/**
 * A ballot receipt, as the voting application saved it (`castBallot` returns one). `paramsHex`
 * is the election params the voter saw when voting; a check given the receipt pins them.
 */
export interface Receipt {
  electionId: string;
  pkgDigest: string;
  paramsHex: string;
}

/**
 * Parses a receipt file (JSON text or an already parsed value) into normalised lowercase hex.
 * Throws {@link ReceiptError} on anything that is not `{electionId, pkgDigest, paramsHex}`.
 */
export const parseReceipt = (json: unknown): Receipt => {
  let value: unknown = json;
  if (typeof json === 'string') {
    try {
      value = JSON.parse(json);
    } catch {
      throw new ReceiptError('the receipt is not valid JSON');
    }
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new ReceiptError('the receipt must be a JSON object');
  }
  const { electionId, pkgDigest, paramsHex } = value as Record<string, unknown>;
  for (const [name, field] of Object.entries({ electionId, pkgDigest, paramsHex })) {
    if (typeof field !== 'string') throw new ReceiptError(`the receipt has no ${name}`);
  }
  try {
    return {
      electionId: normalizeId(electionId as string, 'electionId'),
      pkgDigest: normalizeId(pkgDigest as string, 'pkgDigest'),
      paramsHex: normalizeHex(paramsHex as string, 'paramsHex'),
    };
  } catch (err) {
    if (err instanceof InvalidInputError) throw new ReceiptError(`the receipt's ${err.message}`);
    throw err;
  }
};
