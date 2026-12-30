/**
 * Names for the types of the hub's JSON explorer API (`/explorer/v1`). The shapes come from
 * `openapi.ts`, generated from `apps/explorer/openapi.json` (`pnpm gen:api`); never edit them here.
 *
 * Conventions: camelCase keys; ids and bytes as lowercase hex without `0x`; every protocol u64
 * that is not a count, size, index or version as a canonical decimal string; signed times as
 * RFC 3339 UTC strings. Committee indices are 1-based.
 */
import type { components } from './openapi';

type Schemas = components['schemas'];
/** `K` of `T` made optional: a hub before schema 17 does not send them. */
type Since17<T, K extends keyof T> = Omit<T, K> & Partial<Pick<T, K>>;

export type HubInfo = Schemas['Info'];
export type StateCounts = Schemas['StateCounts'];
export type ElectionState = Schemas['StateName'];
export type FailureKind = Schemas['Failure'];
export type Consistency = Schemas['ConsistencyName'];
export type EligibilityKind = Schemas['EligibilityKind'];
export type EligibilityParams = Schemas['EligibilityParams'];
export type Pagination = Schemas['Pagination'];
export type ApiErrorBody = Schemas['ErrorBody'];

/** `title` is the hub's reading of the description, unchecked: show it as such. */
export type ElectionSummary = Since17<Schemas['ElectionSummary'], 'title'>;
/**
 * `pruned` comes from hubs of schema 19 on, `group` from schema 21 on, `proofSuite` from protocol
 * 14 on. `group` is the description's claim: show it only once a pinned manifest lists it.
 */
export type ElectionDetail = Since17<
  Schemas['ElectionDetail'],
  'title' | 'timeline' | 'pruned' | 'group' | 'proofSuite'
>;
/** The proof suite of an election's stored policy, and whether it is an earlier one. */
export type ProofSuite = Schemas['ProofSuite'];
/** The group the election's description claims, and the manifest this hub stored for it. */
export type ElectionGroupClaim = Schemas['ElectionGroup'];
/** Every manifest and amendment a hub holds for a group, as signed, hub-reported. */
export type GroupDetail = Schemas['GroupView'];
/** A step of an election's life as the hub's clock saw it (unix ms), unsigned. */
export type TimelineStep = Schemas['TimelineStep'];
/** Logged packages per bucket by their voter-signed cast time, revotes included. */
export type ElectionActivity = Schemas['Activity'];
/** Every field of the organizer-signed `ElectionParams`. */
export type ElectionParams = Schemas['Params'];
export type CommitteeMember = Schemas['CommitteeMember'];

export type BatchSummary = Schemas['Batch'];
export type BatchDetail = Schemas['BatchDetail'];
export type BallotSummary = Schemas['BatchBallot'];
/** What the hub reports about one package: a union on `status`. */
export type BallotDetail = Schemas['BallotStatus'];
/**
 * The hub's own word on a package (`unknown`, `logged`, `quarantined`, `rejected`), unverified. The
 * voter's certified fate is `BallotStatus`.
 */
export type BallotLookupStatus = BallotDetail['status'];
export type LoggedBallot = Extract<BallotDetail, { status: 'logged' }>;
export type RejectedBallot = Extract<BallotDetail, { status: 'rejected' }>;

/** `proofsRoot` is `null` for a freeze from before protocol 14; an older hub does not send it. */
export type FreezeView = Since17<Schemas['FreezeView'], 'proofsRoot'>;
export type ResultDetail = Omit<Since17<Schemas['ResultView'], 'countedCount'>, 'freeze'> & {
  freeze: FreezeView | null;
};
export type PartialSum = Schemas['Partial'];
export type Exclusion = Schemas['Exclusion'];
export type ComplaintSummary = Schemas['Complaint'];
export type ComplaintKind = Schemas['ComplaintKind'];
/** Informational: never a trust anchor. */
export type WardenInfo = Since17<
  Schemas['Warden'],
  'electionCount' | 'connectedSince' | 'lastSeen'
>;
export type SearchHit = Schemas['SearchHit'];

/** A list answer: the items under `K`, and the page position. */
export type Page<K extends string, T> = { [P in K]: T[] } & { pagination: Pagination };

/** `page` is 0-based (default 0); `limit` is 1..100 (default 20). */
export interface PageQuery {
  page?: number;
  limit?: number;
}

export interface ElectionsQuery extends PageQuery {
  state?: ElectionState;
  /** Organizer public key, hex. */
  organizer?: string;
  /** Elections whose committee holds this warden id. */
  warden?: string;
}

export const ELECTION_STATES: readonly ElectionState[] = Object.freeze([
  'key_ceremony',
  'ready',
  'closing',
  'tallying',
  'finished',
  'failed',
] as const);

const COUNT_KEYS: Readonly<Record<ElectionState, keyof StateCounts>> = {
  key_ceremony: 'keyCeremony',
  ready: 'ready',
  closing: 'closing',
  tallying: 'tallying',
  finished: 'finished',
  failed: 'failed',
};

/** The number of elections in `state`: `/info` counts `key_ceremony` under `keyCeremony`. */
export const stateCount = (info: Pick<HubInfo, 'elections'>, state: ElectionState): number =>
  info.elections[COUNT_KEYS[state]];
