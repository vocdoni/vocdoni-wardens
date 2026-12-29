import { InvalidInputError, ReceiptError } from '../errors';
import { runtimeOption } from '../keys/signRequest';
import type { WardensRuntime } from '../runtime/types';

/**
 * A ballot receipt, as the voting application saved it (`castBallot` returns one). `paramsHex`
 * is the election params the voter saw when voting; a check given the receipt pins them.
 */
export interface Receipt {
  electionId: string;
  pkgDigest: string;
  paramsHex: string;
}

const KEYS = ['electionId', 'pkgDigest', 'paramsHex'] as const;
const ID = /^[0-9a-f]{64}$/;
const HEX = /^(?:[0-9a-f]{2})+$/;

/**
 * The receipt's shape, as strict as the CLI's file: exactly the three keys, lowercase hex
 * without `0x`, 32-byte ids. The params are decoded by `receipt_check` or the check itself.
 */
export const receiptShape = (value: unknown): Receipt => {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new ReceiptError('the receipt must be a JSON object');
  }
  const fields = value as Record<string, unknown>;
  const keys = Object.keys(fields);
  if (keys.length !== KEYS.length || !KEYS.every(k => keys.includes(k))) {
    throw new ReceiptError(`the receipt must have exactly the keys ${KEYS.join(', ')}`);
  }
  const hex = (key: (typeof KEYS)[number], pattern: RegExp, what: string): string => {
    const field = fields[key];
    if (typeof field !== 'string' || !pattern.test(field)) {
      throw new ReceiptError(`the receipt's ${key} must be ${what}`);
    }
    return field;
  };
  return {
    electionId: hex('electionId', ID, '64 lowercase hex characters'),
    pkgDigest: hex('pkgDigest', ID, '64 lowercase hex characters'),
    paramsHex: hex('paramsHex', HEX, 'lowercase hex'),
  };
};

const jsonOf = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    throw new ReceiptError('the receipt is not valid JSON');
  }
};

/** {@link receiptShape} of a receipt or of its JSON text. */
export const receiptOf = (value: unknown): Receipt =>
  receiptShape(typeof value === 'string' ? jsonOf(value) : value);

/**
 * Parses a receipt file (SDK spec §2): strict on its shape, then checked in WASM, where the
 * params must decode canonically and name `electionId`. Throws {@link ReceiptError}.
 */
export const parseReceipt = async (
  json: string,
  options?: { runtime?: WardensRuntime }
): Promise<Receipt> => {
  if (typeof json !== 'string') throw new ReceiptError('the receipt must be JSON text');
  const receipt = receiptShape(jsonOf(json));
  try {
    await runtimeOption(options).call('receipt_check', [JSON.stringify(receipt)]);
  } catch (err) {
    if (err instanceof InvalidInputError && err.reason === 'receipt') {
      throw new ReceiptError(`the receipt was refused: ${err.message}`);
    }
    throw err;
  }
  return receipt;
};

/** The receipt file's JSON, the form {@link parseReceipt} and `wardens-cli` read. */
export const serializeReceipt = (receipt: Receipt): string => {
  const { electionId, pkgDigest, paramsHex } = receiptShape(receipt);
  return JSON.stringify({ electionId, pkgDigest, paramsHex });
};
