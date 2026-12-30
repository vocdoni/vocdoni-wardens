import { InvalidInputError } from '../errors';
import { requireU64, toBigUint64Array } from '../integers';
import { parseCredential, parsePublicKey } from '../keys/serialize';
import { hexToBytes, normalizeId } from '../utils/hex';
import type { BallotConfig } from './types';

/** A {@link BallotConfig} checked and copied: integers, hex and bytes, before any WASM call. */
export interface BallotInputs {
  electionId: string;
  votes: BigUint64Array;
  weight?: bigint;
  credential: Uint8Array | null;
  policy?: Uint8Array;
  expectedParams: Uint8Array | null;
  expectedOrganizer: Uint8Array | null;
  allowThetaOne: boolean;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

/** Refuses a config before anything is fetched, built or signed (SDK spec D6). */
export const ballotInputs = (config: BallotConfig): BallotInputs => {
  if (!isObject(config))
    throw new InvalidInputError('ballot', 'the ballot config must be an object');
  const electionId = normalizeId(config.electionId, 'electionId');
  const votes = toBigUint64Array(config.votes, 'votes');
  const weight = config.weight === undefined ? undefined : requireU64(config.weight, 'weight');
  const credential = config.credential === undefined ? null : parseCredential(config.credential);
  if (config.policy !== undefined && !(config.policy instanceof Uint8Array)) {
    throw new InvalidInputError('policy', 'policy must be the bytes of the policy file');
  }
  const policy = config.policy === undefined ? undefined : new Uint8Array(config.policy);
  const expectedParams =
    config.expectedParamsHex === undefined
      ? null
      : hexToBytes(config.expectedParamsHex, 'expectedParamsHex');
  const expectedOrganizer =
    config.expectedOrganizerKey === undefined ? null : parsePublicKey(config.expectedOrganizerKey);
  if (config.allowThetaOne !== undefined && typeof config.allowThetaOne !== 'boolean') {
    throw new InvalidInputError('ballot', 'allowThetaOne must be a boolean');
  }
  return {
    electionId,
    votes,
    weight,
    credential,
    policy,
    expectedParams,
    expectedOrganizer,
    allowThetaOne: config.allowThetaOne ?? false,
  };
};
