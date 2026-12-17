import { InvalidInputError } from '../errors';

const HEX = /^[0-9a-f]*$/;

/** Lowercase hex without `0x`, as the API serves it; throws when `raw` is not hex. */
export const normalizeHex = (raw: string, what = 'value'): string => {
  const hex = String(raw).trim().replace(/^0x/i, '').toLowerCase();
  if (!hex || hex.length % 2 !== 0 || !HEX.test(hex)) {
    throw new InvalidInputError('hex', `${what} is not hex`);
  }
  return hex;
};

/** A 32-byte id (election id, package digest, warden id) as 64 lowercase hex characters. */
export const normalizeId = (raw: string, what = 'id'): string => {
  const hex = normalizeHex(raw, what);
  if (hex.length !== 64) throw new InvalidInputError('hex', `${what} must be 64 hex characters`);
  return hex;
};

/** Whether `raw` is a 32-byte id, with an optional `0x` and in either case. */
export const isId = (raw: string): boolean => /^(0x)?[0-9a-fA-F]{64}$/.test(raw.trim());

/** The bytes of hex input (`0x` and any case accepted); throws `InvalidInputError` `hex`. */
export const hexToBytes = (raw: string, what = 'value'): Uint8Array => {
  const hex = normalizeHex(raw, what);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
};

export const bytesToHex = (bytes: Uint8Array): string => {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
};
