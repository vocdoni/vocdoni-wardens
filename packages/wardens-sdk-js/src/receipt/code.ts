import { runtimeOption } from '../keys/signRequest';
import type { WardensRuntime } from '../runtime/types';
import type { Hex } from '../types';
import { hexToBytes } from '../utils/hex';
import type { Receipt } from './receipt';

/** The parts of a verification code (SPEC.md "Verification code"). */
export interface ReceiptCodeParts {
  electionId: Hex;
  pkgDigest: Hex;
  /** `H("params", canonical(params))` of the params the voter saw. */
  paramsDigest: Hex;
}

const CODE = /^[A-Za-z0-9_-]{130}$/;

/** Whether `text` has a verification code's shape: 130 URL-safe base64 characters, trimmed. */
export const isReceiptCode = (text: unknown): text is string =>
  typeof text === 'string' && CODE.test(text.trim());

/** The 130-character code of a receipt: short enough for a link fragment or a paste. */
export const encodeReceiptCode = async (
  receipt: Receipt,
  options?: { runtime?: WardensRuntime }
): Promise<string> =>
  runtimeOption(options).call('receipt_code_encode', [
    receipt.pkgDigest,
    hexToBytes(receipt.paramsHex, 'paramsHex'),
  ]);

/** Strict: trims whitespace, then exactly the unpadded URL-safe alphabet, 97 bytes, version 1. */
export const decodeReceiptCode = async (
  code: string,
  options?: { runtime?: WardensRuntime }
): Promise<ReceiptCodeParts> =>
  JSON.parse(await runtimeOption(options).call('receipt_code_decode', [code])) as ReceiptCodeParts;
