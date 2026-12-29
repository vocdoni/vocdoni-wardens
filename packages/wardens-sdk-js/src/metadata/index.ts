import { InvalidInputError, VerificationError } from '../errors';
import { toBigUint64Array } from '../integers';
import { runtimeOption } from '../keys/signRequest';
import { modeFromJson, type ModeJson } from '../organizer/convert';
import type { BallotMode } from '../organizer/types';
import type { WardensRuntime } from '../runtime/types';
import type { Hex } from '../types';
import { hexToBytes, normalizeId } from '../utils/hex';

/** How voters reach the ballot: a link each, a link by mail, or one link behind a gate. */
export type AccessMode = 'links' | 'email' | 'open';
/** The four ballot layouts of SPEC.md "Election metadata"; each is exactly one ballot mode. */
export type LayoutKind = 'single' | 'multiple' | 'ranked' | 'yesno';

/** An option of a question, or a statement of a `yesno` layout. */
export interface MetadataOption {
  title: string;
  description: string;
}

/**
 * The ballot of a description. The election's title and description are the question: `single`
 * picks one of 2 to 12 options (or the blank option, the last field); `multiple` picks `min` to
 * `max` of them; `ranked` orders them all; `yesno` approves any of 2 to 64 statements.
 */
export type BallotLayout =
  | { type: 'single'; options: MetadataOption[]; blank?: boolean }
  | { type: 'multiple'; options: MetadataOption[]; min: number; max: number }
  | { type: 'ranked'; options: MetadataOption[] }
  | { type: 'yesno'; statements: MetadataOption[] };

/**
 * The group a shard's description binds its election to (SPEC.md "Election groups"). It is a
 * claim until a manifest with the pinned digest lists the election: show "claims a group
 * (unverified)" until then.
 */
export interface MetadataGroup {
  /** The group id, 64 lowercase hex characters. */
  id: string;
  shard: number;
  shards: number;
  /** 0 for the original election, `k` for the k-th rerun. */
  attempt: number;
}

/** What an organizer writes; `buildMetadata` adds `v` and a random `salt`. */
export interface MetadataDraft {
  title: string;
  description: string;
  layout: BallotLayout;
  /** 1 to 64: how many fields a reader shows together. A presentation hint no check reads. */
  groupSize?: number;
  access: AccessMode;
  /** The gate's base URL, for `open` access only. */
  gate?: string;
  /** A shard's group: the document is then version 4. */
  group?: MetadataGroup;
}

/** The stored document (SPEC.md "Election metadata"): version 4 is a shard's, with `group`. */
export interface ElectionMetadata extends MetadataDraft {
  v: 3 | 4;
  salt: string;
}

/** A document's ballot as the checks read it. */
export interface MetadataLayout {
  kind: LayoutKind;
  /** Options, or statements of a `yesno` layout. */
  choices: number;
  /** A `single` layout's blank option, the last field. */
  blank: boolean;
  /** How many choices a ballot makes: `multiple`'s bounds, all for `ranked`, 1 for `single`. */
  min: number;
  max: number;
  /** Choices plus the blank option: the ballot's fields. */
  numFields: number;
  groupSize: number | null;
}

/**
 * A document's exact bytes and what they say, bound to the election's signed params and to the
 * ballot policy those params bind; only such a document is shown.
 */
export interface MetadataDocument {
  bytes: Uint8Array;
  metadata: ElectionMetadata;
  layout: MetadataLayout;
  /** The canonical params the document was checked against. */
  paramsHex: Hex;
  /** The policy bytes the document was checked against. */
  policy: Uint8Array;
}

export interface BuiltMetadata {
  bytes: Uint8Array;
  /** Pass as the election's `organizerNonce`: it binds the bytes to the election id. */
  nonce: Hex;
  layout: MetadataLayout;
  /** The ballot mode the election must take (`ballot.mode`), from the WASM. */
  mode: BallotMode;
}

/**
 * One field's result. `share` is `null` for `ranked` (points), a total of 0 or an inconsistent
 * result. `notApproved` (`yesno` only) is counted ballots minus `value`: a ballot cannot tell a
 * "no" from a blank, so never label it "No".
 */
export interface OptionResult {
  value: bigint;
  share: number | null;
  notApproved: bigint | null;
}

/** A tally read per field of its layout. */
export interface LayoutResult {
  kind: LayoutKind;
  /** One per field, the blank option last. `ranked`: Borda points per option. */
  options: OptionResult[];
  blank: boolean;
  /** The sum checks of SPEC.md 4.5 passed; every ballot was proven, so they should. */
  consistent: boolean;
}

/** A voter's choice: option or statement indices (blank = the number of options), ranked best first. */
export type Answer = readonly number[];

type Opts = { runtime?: WardensRuntime };
type LayoutJson = MetadataLayout;

const MIN_OPTIONS = 2;
const MAX_OPTIONS = 12;
const MIN_STATEMENTS = 2;
const MAX_STATEMENTS = 64;

const bytesOf = (doc: Uint8Array | MetadataDocument): Uint8Array =>
  doc instanceof Uint8Array ? doc : doc.bytes;

const layoutErr = (message: string) => new InvalidInputError('layout', message);

const count = (value: unknown, what: string, min: number, max: number): number => {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    throw layoutErr(`${what} must be ${min} to ${max}`);
  }
  return value;
};

const listLength = (value: unknown, what: string): number => {
  if (!Array.isArray(value)) throw layoutErr(`${what} must be a list`);
  return value.length;
};

interface Shape {
  kind: LayoutKind;
  fields: number;
  min: number;
  max: number;
}

// The bounds of SPEC.md 4.5 on a layout's choices, blank option and `min..max`.
const shape = (
  kind: unknown,
  choices: number,
  blank: unknown,
  min: unknown,
  max: unknown
): Shape => {
  const what = kind === 'yesno' ? 'statements' : 'options';
  const n = count(
    choices,
    `the number of ${what}`,
    kind === 'yesno' ? MIN_STATEMENTS : MIN_OPTIONS,
    kind === 'yesno' ? MAX_STATEMENTS : MAX_OPTIONS
  );
  switch (kind) {
    case 'single':
      if (blank !== undefined && typeof blank !== 'boolean') {
        throw layoutErr('blank must be a boolean');
      }
      return { kind, fields: n + (blank ? 1 : 0), min: 1, max: 1 };
    case 'multiple': {
      const hi = count(max, 'max', 1, n);
      return { kind, fields: n, min: count(min, 'min', 0, hi), max: hi };
    }
    case 'ranked':
      return { kind, fields: n, min: n, max: n };
    case 'yesno':
      return { kind, fields: n, min: 0, max: n };
    default:
      throw layoutErr('the layout must be single, multiple, ranked or yesno');
  }
};

// `BallotLayout` (a draft's, tagged by `type`) or `MetadataLayout` (a parsed document's, `kind`).
const shapeOf = (layout: BallotLayout | MetadataLayout): Shape => {
  if (typeof layout !== 'object' || layout === null) throw layoutErr('a layout is an object');
  if ('kind' in layout) {
    return shape(layout.kind, layout.choices, layout.blank, layout.min, layout.max);
  }
  const l = layout as Partial<Record<string, unknown>>;
  const list = l.type === 'yesno' ? 'statements' : 'options';
  return shape(l.type, listLength(l[list], list), l.blank, l.min, l.max);
};

/**
 * The ballot mode an election with this layout must take (SPEC.md 4.5 table): unweighted, cost
 * exponent 1. Throws `InvalidInputError` `layout` when the layout breaks its own bounds; the lane
 * cap, which depends on `maxWeight` and the voter count, is checked by `prepareElection`.
 */
export const modeOfLayout = (layout: BallotLayout | MetadataLayout): BallotMode => {
  const { kind, fields, min, max } = shapeOf(layout);
  const n = BigInt(fields);
  const points = (n * (n - 1n)) / 2n;
  const [maxValue, unique, minSum, maxSum] =
    kind === 'single'
      ? [1n, false, 1n, 1n]
      : kind === 'multiple'
        ? [1n, false, BigInt(min), BigInt(max)]
        : kind === 'ranked'
          ? [n - 1n, true, points, points]
          : [1n, false, 0n, n];
  return {
    numFields: fields,
    minValue: 0n,
    maxValue,
    uniqueValues: unique,
    costExponent: 1,
    maxValueSum: maxSum,
    minValueSum: minSum,
    costFromWeight: false,
    weighted: false,
  };
};

/** The document of `draft` with `v: 3` (`v: 4` with a group) and a fresh salt, checked by its own rules. */
export const buildMetadata = async (
  draft: MetadataDraft,
  options?: Opts
): Promise<BuiltMetadata> => {
  const out = JSON.parse(
    await runtimeOption(options).call('metadata_build', [JSON.stringify(draft)])
  ) as { bytes: string; nonce: string; layout: LayoutJson; mode: ModeJson };
  return {
    bytes: hexToBytes(out.bytes),
    nonce: out.nonce,
    layout: out.layout,
    mode: modeFromJson(out.mode),
  };
};

/**
 * `bytes` as the description of election `electionId` with canonical params `paramsHex` and
 * the ballot `policy` the hub serves: the policy must bind the params, the params' id derive
 * from their nonce and the nonce from the bytes, and the layout's mode be the policy's. Throws
 * `VerificationError` (`policy` or `metadata_mismatch`) otherwise.
 */
export const openMetadata = async (
  bytes: Uint8Array,
  paramsHex: Hex,
  policy: Uint8Array,
  electionId: Hex,
  options?: Opts
): Promise<MetadataDocument> => {
  const out = JSON.parse(
    await runtimeOption(options).call('metadata_open', [
      bytes,
      hexToBytes(paramsHex, 'paramsHex'),
      policy,
      electionId,
    ])
  ) as { metadata: ElectionMetadata; layout: LayoutJson };
  return {
    bytes,
    metadata: out.metadata,
    layout: out.layout,
    paramsHex: paramsHex.toLowerCase(),
    policy: new Uint8Array(policy),
  };
};

/** The layout of a document by its own rules (an editor's preview). */
export const metadataLayout = async (
  doc: Uint8Array | MetadataDocument,
  options?: Opts
): Promise<MetadataLayout> =>
  JSON.parse(await runtimeOption(options).call('metadata_layout', [bytesOf(doc)])) as LayoutJson;

/** The ballot's field values for `answer`; throws `BallotRuleError` when it breaks a rule. */
export const encodeAnswers = async (
  doc: Uint8Array | MetadataDocument,
  answer: Answer,
  options?: Opts
): Promise<bigint[]> => [
  ...(await runtimeOption(options).call('ballot_encode', [bytesOf(doc), JSON.stringify(answer)])),
];

/** `null` when `answer` follows the rules, else why not. */
export const validateAnswers = async (
  doc: Uint8Array | MetadataDocument,
  answer: Answer,
  options?: Opts
): Promise<string | null> => {
  try {
    await encodeAnswers(doc, answer, options);
    return null;
  } catch (err) {
    if (err instanceof Error) return err.message;
    throw err;
  }
};

/** Options of the top-level `decodeTally`. */
export interface LayoutTallyOptions extends Opts {
  /**
   * A digest you trust, such as a verified report's `paramsDigest`: the params `doc` was opened
   * against must have it, else `VerificationError` `params_mismatch`.
   */
  paramsDigest?: Hex;
}

/**
 * The published lane tally read per field of `doc`'s layout for `counted` ballots, with the sum
 * checks and a `yesno` layout's "did not approve"; checked again against the params and policy
 * `openMetadata` bound the document to. Those params are the hub's word unless `paramsDigest`
 * binds them to a check's.
 */
export const decodeTally = async (
  doc: MetadataDocument,
  tally: readonly (bigint | string)[],
  counted: number | bigint,
  options?: LayoutTallyOptions
): Promise<LayoutResult> => {
  if (options?.paramsDigest !== undefined) {
    const want = normalizeId(options.paramsDigest, 'paramsDigest');
    const got = await runtimeOption(options).call('params_digest', [
      hexToBytes(doc.paramsHex, 'paramsHex'),
    ]);
    if (got !== want) {
      throw new VerificationError(
        'params_mismatch',
        'the description was opened against other params than the ones the check authenticated'
      );
    }
  }
  const raw = JSON.parse(
    await runtimeOption(options).call('tally_decode', [
      doc.bytes,
      hexToBytes(doc.paramsHex, 'paramsHex'),
      doc.policy,
      toBigUint64Array(
        tally.map(v => BigInt(v)),
        'tally'
      ),
      BigInt(counted),
    ])
  ) as {
    kind: LayoutKind;
    options: { value: string; share: number | null; notApproved: string | null }[];
    blank: boolean;
    consistent: boolean;
  };
  return {
    ...raw,
    options: raw.options.map(o => ({
      value: BigInt(o.value),
      share: o.share,
      notApproved: o.notApproved === null ? null : BigInt(o.notApproved),
    })),
  };
};

/** `H("election-metadata", bytes)`, the nonce that binds a document to an election id. */
export const metadataNonce = async (bytes: Uint8Array, options?: Opts): Promise<Hex> =>
  runtimeOption(options).call('metadata_nonce_hex', [bytes]);
