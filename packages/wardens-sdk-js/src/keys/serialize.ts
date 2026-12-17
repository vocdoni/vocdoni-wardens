import { InvalidInputError, SignerError } from '../errors';
import type { Hex } from '../types';
import { bytesToHex, hexToBytes } from '../utils/hex';

/** Sizes of SDK spec §2 "Serialization". */
export const SEED_BYTES = 32;
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;
export const VOTER_ID_BYTES = 32;
/** A CSP credential (SPEC.md §12.1). */
export const CREDENTIAL_BYTES = 3381;

// A copy, never a view: a Node Buffer's slice shares memory with its pool.
const bytesOf = (input: unknown, what: string): Uint8Array | null => {
  if (input instanceof Uint8Array) return new Uint8Array(input);
  if (typeof input === 'string') return hexToBytes(input, what);
  return null;
};

/** A verifying key from bytes or hex; throws `SignerError` `bad_public_key`. */
export const parsePublicKey = (input: Uint8Array | Hex): Uint8Array => {
  let bytes: Uint8Array | null;
  try {
    bytes = bytesOf(input, 'the public key');
  } catch {
    bytes = null;
  }
  if (bytes?.length !== PUBLIC_KEY_BYTES) {
    throw new SignerError('bad_public_key', `a public key is ${PUBLIC_KEY_BYTES} bytes`);
  }
  return bytes;
};

/** Lowercase hex without `0x`, the hub's `--organizers` file format. */
export const publicKeyToHex = (publicKey: Uint8Array | Hex): Hex =>
  bytesToHex(parsePublicKey(publicKey));

/** A credential from bytes or hex; throws `InvalidInputError` `credential`. */
export const parseCredential = (input: Uint8Array | Hex): Uint8Array => {
  let bytes: Uint8Array | null;
  try {
    bytes = bytesOf(input, 'the credential');
  } catch {
    bytes = null;
  }
  if (bytes?.length !== CREDENTIAL_BYTES) {
    throw new InvalidInputError('credential', `a credential is ${CREDENTIAL_BYTES} bytes`);
  }
  return bytes;
};

export const credentialToHex = (credential: Uint8Array | Hex): Hex =>
  bytesToHex(parseCredential(credential));

/** An exported seed as 64 lowercase hex characters. The string cannot be wiped afterwards. */
export const seedToHex = (seed: Uint8Array): Hex => {
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_BYTES) {
    throw new InvalidInputError('seed', `a seed is ${SEED_BYTES} bytes`);
  }
  return bytesToHex(seed);
};
