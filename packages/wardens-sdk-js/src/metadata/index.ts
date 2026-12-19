import { toBigUint64Array } from '../integers';
import { runtimeOption } from '../keys/signRequest';
import type { WardensRuntime } from '../runtime/types';
import type { Hex } from '../types';
import { hexToBytes } from '../utils/hex';

/** How voters reach the ballot: a link each, a link by mail, or one link behind a gate. */
export type AccessMode = 'links' | 'email' | 'open';
export type QuestionType = 'single' | 'multiple' | 'ranked';

export interface MetadataOption {
  title: string;
  description: string;
}

export interface MetadataQuestion {
  title: string;
  description: string;
  type: QuestionType;
  /** 2 to 12. */
  options: MetadataOption[];
  /** Multiple only: how many options a voter picks, default 1 and all. */
  min?: number;
  max?: number;
  /** Single and multiple: a last "blank" option, how a voter abstains. */
  blank?: boolean;
}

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
  /** 1 to 8. */
  questions: MetadataQuestion[];
  access: AccessMode;
  /** The gate's base URL, for `open` access only. */
  gate?: string;
  /** A shard's group: the document is then version 2. */
  group?: MetadataGroup;
}

/** The stored document (SPEC.md "Election metadata"): version 2 is a shard's, with `group`. */
export interface ElectionMetadata extends MetadataDraft {
  v: 1 | 2;
  salt: string;
}

export interface QuestionLayout {
  type: QuestionType;
  /** The question's fields are `first .. first + fields`, its blank option last. */
  first: number;
  fields: number;
  blank: boolean;
  min: number;
  max: number;
}

/** The ballot fields a document lays out: the params' `numFields` and `maxValue`. */
export interface MetadataLayout {
  numFields: number;
  maxValue: number;
  questions: QuestionLayout[];
}

/** A document's exact bytes and what they say; only bytes bound to the election are trusted. */
export interface MetadataDocument {
  bytes: Uint8Array;
  metadata: ElectionMetadata;
  layout: MetadataLayout;
}

export interface BuiltMetadata {
  bytes: Uint8Array;
  /** Pass as the election's `organizerNonce`: it binds the bytes to the election id. */
  nonce: Hex;
  layout: MetadataLayout;
}

/** One option's result. `share` is `null` for ranked questions (points), a total of 0 or a
 * question whose totals do not add up. */
export interface OptionResult {
  value: bigint;
  share: number | null;
}

export interface QuestionResult {
  type: QuestionType;
  /** One per option, the blank option last. */
  options: OptionResult[];
  blank: boolean;
  /** The sum checks passed. They prove nothing: a dishonest client can keep them right. */
  consistent: boolean;
}

/** A voter's choice: option indices per question (blank = options.length), ranked best first. */
export type Answers = readonly (readonly number[])[];

type Opts = { runtime?: WardensRuntime };
type LayoutJson = Omit<MetadataLayout, 'questions'> & {
  questions: (Omit<QuestionLayout, 'type'> & { kind: QuestionType })[];
};

const layoutOf = ({ questions, ...rest }: LayoutJson): MetadataLayout => ({
  ...rest,
  questions: questions.map(({ kind, ...q }) => ({ type: kind, ...q })),
});

const bytesOf = (doc: Uint8Array | MetadataDocument): Uint8Array =>
  doc instanceof Uint8Array ? doc : doc.bytes;

/** The document of `draft` with `v: 1` (`v: 2` with a group) and a fresh salt, checked by its own rules. */
export const buildMetadata = async (
  draft: MetadataDraft,
  options?: Opts
): Promise<BuiltMetadata> => {
  const out = JSON.parse(
    await runtimeOption(options).call('metadata_build', [JSON.stringify(draft)])
  ) as { bytes: string; nonce: string; layout: LayoutJson };
  return { bytes: hexToBytes(out.bytes), nonce: out.nonce, layout: layoutOf(out.layout) };
};

/**
 * `bytes` as the description of election `electionId` with canonical params `paramsHex` (as
 * served): the params' id must derive from their nonce and the nonce from the bytes, then the
 * document must fit the params. Throws `VerificationError` `metadata_mismatch` otherwise.
 */
export const openMetadata = async (
  bytes: Uint8Array,
  paramsHex: Hex,
  electionId: Hex,
  options?: Opts
): Promise<MetadataDocument> => {
  const out = JSON.parse(
    await runtimeOption(options).call('metadata_open', [
      bytes,
      hexToBytes(paramsHex, 'paramsHex'),
      electionId,
    ])
  ) as { metadata: ElectionMetadata; layout: LayoutJson };
  return { bytes, metadata: out.metadata, layout: layoutOf(out.layout) };
};

/** The layout of a document by its own rules (an editor's preview). */
export const metadataLayout = async (
  doc: Uint8Array | MetadataDocument,
  options?: Opts
): Promise<MetadataLayout> =>
  layoutOf(
    JSON.parse(await runtimeOption(options).call('metadata_layout', [bytesOf(doc)])) as LayoutJson
  );

/** The ballot's field values for `answers`; throws `BallotRuleError` when they break a rule. */
export const encodeAnswers = async (
  doc: Uint8Array | MetadataDocument,
  answers: Answers,
  options?: Opts
): Promise<bigint[]> => [
  ...(await runtimeOption(options).call('ballot_encode', [bytesOf(doc), JSON.stringify(answers)])),
];

/** `null` when `answers` follow the rules, else why not. */
export const validateAnswers = async (
  doc: Uint8Array | MetadataDocument,
  answers: Answers,
  options?: Opts
): Promise<string | null> => {
  try {
    await encodeAnswers(doc, answers, options);
    return null;
  } catch (err) {
    if (err instanceof Error) return err.message;
    throw err;
  }
};

/**
 * A stock tally read by question for `counted` ballots, with the sum checks; `paramsHex` must be
 * the params the document is bound to.
 */
export const decodeTally = async (
  doc: Uint8Array | MetadataDocument,
  paramsHex: Hex,
  tally: readonly (bigint | string)[],
  counted: number | bigint,
  options?: Opts
): Promise<QuestionResult[]> => {
  const raw = JSON.parse(
    await runtimeOption(options).call('tally_decode', [
      bytesOf(doc),
      hexToBytes(paramsHex, 'paramsHex'),
      toBigUint64Array(
        tally.map(v => BigInt(v)),
        'tally'
      ),
      BigInt(counted),
    ])
  ) as {
    kind: QuestionType;
    options: { value: string; share: number | null }[];
    blank: boolean;
    consistent: boolean;
  }[];
  return raw.map(({ kind, options: opts, ...q }) => ({
    type: kind,
    options: opts.map(o => ({ value: BigInt(o.value), share: o.share })),
    ...q,
  }));
};

/** `H("election-metadata", bytes)`, the nonce that binds a document to an election id. */
export const metadataNonce = async (bytes: Uint8Array, options?: Opts): Promise<Hex> =>
  runtimeOption(options).call('metadata_nonce_hex', [bytes]);
