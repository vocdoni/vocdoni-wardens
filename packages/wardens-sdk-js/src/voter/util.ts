import type { Logger } from '../config';
import { SignerError, WardensError } from '../errors';
import { requireSafeUint } from '../integers';
import { PUBLIC_KEY_BYTES } from '../keys/serialize';
import type { SignRequest, WardensSigner } from '../keys/types';

/** The configured signer, or `SignerError` `missing`. */
export const requireSigner = (signer: WardensSigner | undefined, what: string): WardensSigner => {
  if (!signer) throw new SignerError('missing', `${what} needs a signer in the configuration`);
  return signer;
};

/** The signer's verifying key; a device failure is `SignerError` `rejected`. */
export const publicKeyOf = async (signer: WardensSigner): Promise<Uint8Array> => {
  let key: unknown;
  try {
    key = await signer.getPublicKey();
  } catch (err) {
    if (err instanceof WardensError) throw err;
    throw new SignerError('rejected', 'the signer did not give its public key', { cause: err });
  }
  if (!(key instanceof Uint8Array) || key.length !== PUBLIC_KEY_BYTES) {
    throw new SignerError(
      'bad_public_key',
      `the signer's public key is not ${PUBLIC_KEY_BYTES} bytes`
    );
  }
  return new Uint8Array(key);
};

/**
 * The signature of `request`. A refusal that is not the SDK's own is `SignerError` `rejected`;
 * the bytes are checked in WASM afterwards, so a wrong signature never reaches the hub.
 */
export const signWith = async (
  signer: WardensSigner,
  request: SignRequest
): Promise<Uint8Array> => {
  let sig: unknown;
  try {
    sig = await signer.sign(request);
  } catch (err) {
    if (err instanceof WardensError) throw err;
    throw new SignerError('rejected', `the signer refused the ${request.purpose} request`, {
      cause: err,
    });
  }
  if (!(sig instanceof Uint8Array)) {
    throw new SignerError('bad_signature', 'the signer returned no signature bytes');
  }
  return new Uint8Array(sig);
};

/** Calls a synchronous progress callback; what it throws is logged and ignored (SDK spec §8). */
export const emitter =
  <E extends object>(callback: ((event: E) => void) | undefined, logger: Logger) =>
  (event: E) => {
    if (!callback) return;
    try {
      callback(event);
    } catch {
      logger.warn('onProgress threw; ignored');
    }
  };

/** A u64 decimal of a WASM DTO as a JS number, refused unless exact. */
export const safeNumber = (decimal: string, what: string): number =>
  requireSafeUint(Number(decimal), what, { max: Number.MAX_SAFE_INTEGER });
