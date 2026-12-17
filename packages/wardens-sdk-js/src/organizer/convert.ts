import { InvalidInputError } from '../errors';
import { requireSafeUint, toUnixSeconds, u64ToDecimal, U32_MAX } from '../integers';
import { publicKeyToHex } from '../keys/serialize';
import type { Hex } from '../types';
import { parseDecimal } from '../utils/decimal';
import { bytesToHex, hexToBytes, normalizeHex, normalizeId } from '../utils/hex';
import type {
  BallotMode,
  CensusVoter,
  ElectionConfig,
  ElectionParamsInfo,
  PolicyFile,
  PreparedElection,
} from './types';

/** `ParamsJson` of the WASM: u64 values as decimal strings. */
export interface ParamsJson {
  version: number;
  electionId: string;
  organizerNonce: string;
  nu: number;
  theta: number;
  quorumQ: number;
  numFields: number;
  maxValue: string;
  start: string;
  end: string;
  flags: number;
  organizerPk: string;
  eligibility:
    | { type: 'census'; root: string; size: number }
    | { type: 'csp'; cspPublicKey: string; maxVoters: number };
  ballotRules: string;
  committee: string[];
}

export interface PolicyFileJson {
  electionId: string;
  fileName: string;
  sha256: string;
  rulesDigest: string;
  policyDigest: string;
}

/** `PreparedJson` of the WASM: `describe()`, and the `expected_json` of `prepared_check`. */
export interface PreparedJson {
  electionId: string;
  paramsHex: string;
  params: ParamsJson;
  policy: PolicyFileJson | null;
}

const config = (message: string) => new InvalidInputError('config', message);
const malformed = (message: string) => new InvalidInputError('prepared', message);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const u8 = (value: unknown, what: string) => requireSafeUint(value, what, { max: 255 });
const u32 = (value: unknown, what: string) => requireSafeUint(value, what, { max: U32_MAX });

const hexOf = (value: unknown, what: string): Hex => {
  if (value instanceof Uint8Array) return bytesToHex(value);
  if (typeof value !== 'string') throw config(`${what} must be bytes or hex`);
  return normalizeHex(value, what);
};

const voterJson = (voter: CensusVoter, i: number) => {
  if (!isObject(voter)) throw config(`voter ${i} must be an object`);
  const { voterId, publicKey, weight } = voter as Record<string, unknown>;
  if ((voterId === undefined) === (publicKey === undefined)) {
    throw config(`voter ${i} needs exactly one of voterId and publicKey`);
  }
  const out: { voterId?: string; publicKey?: string; weight?: string } = {};
  if (voterId !== undefined) {
    if (typeof voterId !== 'string') throw config(`voter ${i}: voterId must be hex`);
    out.voterId = normalizeId(voterId, `voter ${i} id`);
  } else {
    out.publicKey = publicKeyToHex(publicKey as Uint8Array | Hex);
  }
  if (weight !== undefined) out.weight = u64ToDecimal(weight, `voter ${i} weight`);
  return out;
};

const modeJson = (mode: BallotMode) => {
  if (!isObject(mode)) throw config('ballot.mode must be an object');
  const flag = (key: keyof BallotMode) => {
    if (typeof mode[key] !== 'boolean') throw config(`ballot.mode.${key} must be a boolean`);
    return mode[key] as boolean;
  };
  return {
    numFields: u8(mode.numFields, 'ballot.mode.numFields'),
    minValue: u64ToDecimal(mode.minValue, 'ballot.mode.minValue'),
    maxValue: u64ToDecimal(mode.maxValue, 'ballot.mode.maxValue'),
    uniqueValues: flag('uniqueValues'),
    costExponent: u8(mode.costExponent, 'ballot.mode.costExponent'),
    maxValueSum: u64ToDecimal(mode.maxValueSum, 'ballot.mode.maxValueSum'),
    minValueSum: u64ToDecimal(mode.minValueSum, 'ballot.mode.minValueSum'),
    costFromWeight: flag('costFromWeight'),
    weighted: flag('weighted'),
  };
};

/**
 * The `config_json` of `election_prepare`. Every integer crosses the boundary here, before any
 * WASM call; the WASM parses the result strictly.
 */
export const configToJson = (input: ElectionConfig): string => {
  if (!isObject(input)) throw config('the election config must be an object');
  const { eligibility, ballot } = input;
  const out: Record<string, unknown> = {
    nu: u8(input.nu, 'nu'),
    theta: u8(input.theta, 'theta'),
    quorumQ: u8(input.quorumQ, 'quorumQ'),
  };
  if (input.committee !== undefined) {
    if (!Array.isArray(input.committee)) throw config('committee must be a list of warden ids');
    out.committee = input.committee.map((id, i) => {
      if (typeof id !== 'string') throw config(`committee[${i}] must be hex`);
      return normalizeId(id, `committee[${i}]`);
    });
  }
  if (input.allowThetaOne !== undefined) {
    if (typeof input.allowThetaOne !== 'boolean') throw config('allowThetaOne must be a boolean');
    out.allowThetaOne = input.allowThetaOne;
  }
  if (input.organizerNonce !== undefined) {
    out.organizerNonce = normalizeId(input.organizerNonce, 'organizerNonce');
  } else if (input.metadata !== undefined) {
    throw config('metadata needs createElection, or organizerNonce from buildMetadata');
  }
  if (input.start !== undefined) out.start = String(toUnixSeconds(input.start, 'start'));
  out.end = String(toUnixSeconds(input.end, 'end'));

  if (!isObject(eligibility)) throw config('eligibility must be an object');
  if (eligibility.type === 'census') {
    if (!Array.isArray(eligibility.voters)) throw config('eligibility.voters must be a list');
    out.eligibility = { type: 'census', voters: eligibility.voters.map(voterJson) };
  } else if (eligibility.type === 'csp') {
    out.eligibility = {
      type: 'csp',
      cspPublicKey: hexOf(eligibility.cspPublicKey, 'eligibility.cspPublicKey'),
      maxVoters: u32(eligibility.maxVoters, 'eligibility.maxVoters'),
    };
  } else {
    throw config('eligibility.type must be "census" or "csp"');
  }

  if (!isObject(ballot)) throw config('ballot must be an object');
  if (ballot.type === 'stock') {
    out.ballot = {
      type: 'stock',
      numFields: u8(ballot.numFields, 'ballot.numFields'),
      maxValue: u64ToDecimal(ballot.maxValue, 'ballot.maxValue'),
    };
  } else if (ballot.type === 'verified') {
    out.ballot = {
      type: 'verified',
      mode: modeJson(ballot.mode),
      maxWeight: u64ToDecimal(ballot.maxWeight, 'ballot.maxWeight'),
    };
  } else {
    throw config('ballot.type must be "stock" or "verified"');
  }
  return JSON.stringify(out);
};

/** The WASM's description, with u64 values as bigint. */
export const paramsFromJson = (p: ParamsJson): ElectionParamsInfo => ({
  version: p.version,
  electionId: p.electionId,
  organizerNonce: p.organizerNonce,
  nu: p.nu,
  theta: p.theta,
  quorumQ: p.quorumQ,
  numFields: p.numFields,
  maxValue: BigInt(p.maxValue),
  start: BigInt(p.start),
  end: BigInt(p.end),
  flags: p.flags,
  organizerPk: p.organizerPk,
  eligibility: { ...p.eligibility },
  ballotRules: p.ballotRules,
  committee: [...p.committee],
});

// u64 fields become decimal strings; any other field goes as it is, for the WASM's strict
// parse to refuse a wrong type.
const toJson = (value: unknown): string =>
  JSON.stringify(value, (_key, v: unknown) => (typeof v === 'bigint' ? v.toString() : v));

const policyMeta = (policy: PolicyFile | PolicyFileJson): PolicyFileJson => ({
  electionId: policy.electionId,
  fileName: policy.fileName,
  sha256: policy.sha256,
  rulesDigest: policy.rulesDigest,
  policyDigest: policy.policyDigest,
});

/** The `expected_json` of a caller's draft: every non-authoritative field. */
export const expectedJson = (prepared: PreparedElection): string =>
  toJson({
    electionId: prepared.electionId,
    paramsHex: prepared.paramsHex,
    params: prepared.params,
    policy: isObject(prepared.policy) ? policyMeta(prepared.policy) : prepared.policy,
  });

/** A draft from the WASM's description and bytes. */
export const preparedOf = (
  described: PreparedJson,
  census: Uint8Array,
  policy: Uint8Array | null
): PreparedElection => ({
  electionId: described.electionId,
  params: paramsFromJson(described.params),
  paramsHex: described.paramsHex,
  census,
  policy: described.policy && policy ? { ...policyMeta(described.policy), bytes: policy } : null,
});

/** Hex for bytes, decimal strings for u64: the saved form of a draft. */
export const serializePreparedElection = (prepared: PreparedElection): string => {
  if (!isObject(prepared)) throw malformed('a prepared election is an object');
  const { census, policy } = prepared;
  if (!(census instanceof Uint8Array)) throw malformed('census must be bytes');
  if (policy !== null && !(isObject(policy) && policy.bytes instanceof Uint8Array)) {
    throw malformed('policy must be null or carry its bytes');
  }
  return toJson({
    electionId: prepared.electionId,
    paramsHex: prepared.paramsHex,
    params: prepared.params,
    census: bytesToHex(census),
    policy: policy && { ...policyMeta(policy), bytes: bytesToHex(policy.bytes) },
  });
};

const LOWER_HEX = /^(?:[0-9a-f]{2})*$/;

const exactKeys = (value: unknown, keys: readonly string[], what: string) => {
  if (!isObject(value)) throw malformed(`${what} must be an object`);
  const got = Object.keys(value).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) {
    throw malformed(`${what} must have exactly the keys ${want.join(', ')}`);
  }
  return value;
};

const hexField = (value: unknown, what: string, bytes?: number): string => {
  if (typeof value !== 'string' || !LOWER_HEX.test(value)) {
    throw malformed(`${what} must be lowercase hex`);
  }
  if (bytes !== undefined && value.length !== 2 * bytes) {
    throw malformed(`${what} must be ${bytes} bytes`);
  }
  return value;
};

const bytesOfHex = (hex: string): Uint8Array => (hex === '' ? new Uint8Array(0) : hexToBytes(hex));

const intField = (value: unknown, what: string, max: number): number => {
  try {
    return requireSafeUint(value, what, { max });
  } catch {
    throw malformed(`${what} must be an integer from 0 to ${max}`);
  }
};

const decField = (value: unknown, what: string): bigint => {
  try {
    return parseDecimal(value);
  } catch {
    throw malformed(`${what} must be a u64 decimal string`);
  }
};

const PARAMS_KEYS = [
  'version',
  'electionId',
  'organizerNonce',
  'nu',
  'theta',
  'quorumQ',
  'numFields',
  'maxValue',
  'start',
  'end',
  'flags',
  'organizerPk',
  'eligibility',
  'ballotRules',
  'committee',
] as const;

const parseParams = (value: unknown): ElectionParamsInfo => {
  const p = exactKeys(value, PARAMS_KEYS, 'params');
  const e = p.eligibility;
  let eligibility: ElectionParamsInfo['eligibility'];
  if (isObject(e) && e.type === 'census') {
    exactKeys(e, ['type', 'root', 'size'], 'params.eligibility');
    eligibility = {
      type: 'census',
      root: hexField(e.root, 'params.eligibility.root', 32),
      size: intField(e.size, 'params.eligibility.size', U32_MAX),
    };
  } else if (isObject(e) && e.type === 'csp') {
    exactKeys(e, ['type', 'cspPublicKey', 'maxVoters'], 'params.eligibility');
    eligibility = {
      type: 'csp',
      cspPublicKey: hexField(e.cspPublicKey, 'params.eligibility.cspPublicKey'),
      maxVoters: intField(e.maxVoters, 'params.eligibility.maxVoters', U32_MAX),
    };
  } else {
    throw malformed('params.eligibility must be census or csp');
  }
  if (!Array.isArray(p.committee)) throw malformed('params.committee must be a list');
  return {
    version: intField(p.version, 'params.version', 255),
    electionId: hexField(p.electionId, 'params.electionId', 32),
    organizerNonce: hexField(p.organizerNonce, 'params.organizerNonce', 32),
    nu: intField(p.nu, 'params.nu', 255),
    theta: intField(p.theta, 'params.theta', 255),
    quorumQ: intField(p.quorumQ, 'params.quorumQ', 255),
    numFields: intField(p.numFields, 'params.numFields', 255),
    maxValue: decField(p.maxValue, 'params.maxValue'),
    start: decField(p.start, 'params.start'),
    end: decField(p.end, 'params.end'),
    flags: intField(p.flags, 'params.flags', 255),
    organizerPk: hexField(p.organizerPk, 'params.organizerPk'),
    eligibility,
    ballotRules: hexField(p.ballotRules, 'params.ballotRules', 32),
    committee: p.committee.map((id, i) => hexField(id, `params.committee.${i}`, 32)),
  };
};

const POLICY_KEYS = [
  'electionId',
  'fileName',
  'bytes',
  'sha256',
  'rulesDigest',
  'policyDigest',
] as const;

/**
 * The strict shape of a saved draft: exact keys, lowercase hex, decimal strings. The WASM checks
 * of `parsePreparedElection` and the snapshot of `submitElection` follow.
 */
export const parsePreparedShape = (json: string): PreparedElection => {
  if (typeof json !== 'string') throw malformed('a saved prepared election is a JSON string');
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw malformed('a saved prepared election is JSON');
  }
  const o = exactKeys(raw, ['electionId', 'paramsHex', 'params', 'census', 'policy'], 'draft');
  let policy: PolicyFile | null = null;
  if (o.policy !== null) {
    const p = exactKeys(o.policy, POLICY_KEYS, 'policy');
    if (typeof p.fileName !== 'string') throw malformed('policy.fileName must be a string');
    policy = {
      electionId: hexField(p.electionId, 'policy.electionId', 32),
      fileName: p.fileName,
      bytes: bytesOfHex(hexField(p.bytes, 'policy.bytes')),
      sha256: hexField(p.sha256, 'policy.sha256', 32),
      rulesDigest: hexField(p.rulesDigest, 'policy.rulesDigest', 32),
      policyDigest: hexField(p.policyDigest, 'policy.policyDigest', 32),
    };
  }
  return {
    electionId: hexField(o.electionId, 'electionId', 32),
    params: parseParams(o.params),
    paramsHex: hexField(o.paramsHex, 'paramsHex'),
    census: bytesOfHex(hexField(o.census, 'census')),
    policy,
  };
};
