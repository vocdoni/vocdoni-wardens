import type { WardensRuntime } from '../runtime/types';
import type { Hex } from '../types';
import { parsePublicKey } from './serialize';
import { runtimeOption } from './signRequest';

/** `H("voter-id", publicKey)`, computed in WASM; throws `SignerError` `bad_public_key`. */
export const publicKeyToVoterId = async (
  publicKey: Uint8Array | Hex,
  options?: { runtime?: WardensRuntime }
): Promise<Hex> => {
  const runtime = runtimeOption(options);
  return await runtime.call('voter_id', [parsePublicKey(publicKey)]);
};
