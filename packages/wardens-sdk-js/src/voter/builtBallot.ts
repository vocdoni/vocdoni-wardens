import { InvalidInputError } from '../errors';
import { requireSafeUint, requireU64 } from '../integers';
import { runtimeOption } from '../keys/signRequest';
import { parseReceipt } from '../receipt/receipt';
import type { WardensRuntime } from '../runtime/types';
import { bytesToHex, hexToBytes, normalizeId } from '../utils/hex';
import type { BuiltBallot } from './types';

const KEYS = [
  'electionId',
  'pkgDigest',
  'voterId',
  'castAt',
  'weight',
  'envelope',
  'proofBytes',
  'receipt',
] as const;

const bad = (message: string) => new InvalidInputError('ballot', message);

/**
 * Hex for bytes, a decimal string for the weight. The result holds the private delivery
 * ciphertexts: send it only to the hub, never to a log.
 */
export const serializeBuiltBallot = (ballot: BuiltBallot): string =>
  JSON.stringify({
    electionId: ballot.electionId,
    pkgDigest: ballot.pkgDigest,
    voterId: ballot.voterId,
    castAt: ballot.castAt,
    weight: ballot.weight.toString(),
    envelope: bytesToHex(ballot.envelope),
    proofBytes: ballot.proofBytes,
    receipt: ballot.receipt,
  });

/**
 * Strict: exactly the keys {@link serializeBuiltBallot} writes, the receipt checked in WASM and
 * naming this ballot. The envelope itself is checked against the key set by `submitBallot`.
 */
export const parseBuiltBallot = async (
  json: string,
  options?: { runtime?: WardensRuntime }
): Promise<BuiltBallot> => {
  const runtime = runtimeOption(options);
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    throw bad('the ballot is not valid JSON');
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw bad('the ballot must be a JSON object');
  }
  const fields = value as Record<string, unknown>;
  const keys = Object.keys(fields);
  if (keys.length !== KEYS.length || !KEYS.every(k => keys.includes(k))) {
    throw bad(`the ballot must have exactly the keys ${KEYS.join(', ')}`);
  }
  const text = (k: (typeof KEYS)[number]): string => {
    const v = fields[k];
    if (typeof v !== 'string') throw bad(`${k} must be a string`);
    return v;
  };
  const weight = text('weight');
  if (!/^(0|[1-9]\d*)$/.test(weight)) throw bad('weight must be a decimal string');
  const receipt = parseReceipt(fields.receipt);
  await runtime.call('receipt_check', [JSON.stringify(receipt)]);
  const ballot: BuiltBallot = {
    electionId: normalizeId(text('electionId'), 'electionId'),
    pkgDigest: normalizeId(text('pkgDigest'), 'pkgDigest'),
    voterId: normalizeId(text('voterId'), 'voterId'),
    castAt: requireSafeUint(fields.castAt, 'castAt'),
    weight: requireU64(BigInt(weight), 'weight'),
    envelope: hexToBytes(text('envelope'), 'envelope'),
    proofBytes: requireSafeUint(fields.proofBytes, 'proofBytes'),
    receipt,
  };
  if (receipt.electionId !== ballot.electionId || receipt.pkgDigest !== ballot.pkgDigest) {
    throw bad("the receipt is not this ballot's");
  }
  return ballot;
};
