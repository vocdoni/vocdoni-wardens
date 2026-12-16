/**
 * Types of the hub's JSON explorer API (`/explorer/v1`), written by hand from the route table.
 * They live in this one file so that types generated from the hub's `openapi.json` can replace it.
 *
 * Conventions: camelCase keys; ids and bytes as lowercase hex without `0x`; every protocol u64
 * that is not a count, size, index or version as a canonical decimal string; signed times as
 * RFC 3339 UTC strings. The hub serves no timestamp of its own.
 */
import type { DecimalString } from '../utils/decimal';

/** Lowercase hex without `0x`. */
export type Hex = string;
/** RFC 3339 UTC, e.g. `2026-12-16T10:00:00Z`. */
export type Timestamp = string;

/** Page position of a list answer. Pages are 0-based; `lastPage` is 0 for an empty list. */
export interface Pagination {
  totalItems: number;
  previousPage: number | null;
  currentPage: number;
  nextPage: number | null;
  lastPage: number;
}

/** `page` is 0-based (default 0); `limit` is 1..100 (default 20). */
export interface PageParams {
  page?: number;
  limit?: number;
}

/** The body of every error answer. */
export interface ApiErrorBody {
  error: string;
  code: number;
}

export type ElectionState =
  'key_ceremony' | 'ready' | 'closing' | 'tallying' | 'finished' | 'failed';

export const ELECTION_STATES: readonly ElectionState[] = [
  'key_ceremony',
  'ready',
  'closing',
  'tallying',
  'finished',
  'failed',
];

/** Why a failed election failed. */
export type FailureKind = 'ceremony_timeout' | 'tally_timeout' | 'inconsistent';

export type EligibilityKind = 'census' | 'csp';

/** `GET /info`. */
export interface HubInfo {
  protocolVersion: number;
  envelopeVersion: number;
  hubSchemaVersion: number;
  /** This hub has a ballot validator: it runs verified elections and refuses stock ones. */
  verified: boolean;
  wardens: number;
  wardensConnected: number;
  /** Election count per state. */
  elections: Record<ElectionState, number>;
}

/** One row of `GET /elections`. */
export interface ElectionSummary {
  electionId: Hex;
  state: ElectionState;
  start: Timestamp;
  end: Timestamp;
  /** Committee size. */
  nu: number;
  /** Partial sums needed for a tally. */
  theta: number;
  /** Custody acknowledgements needed to log a batch. */
  quorumQ: number;
  numFields: number;
  maxValue: DecimalString;
  eligibility: EligibilityKind;
  /** The params' verified flag: ballots carry validity proofs. */
  verified: boolean;
  organizerPk: Hex;
  batchCount: number;
  ballotCount: number;
  voterCount: number;
}

export type EligibilityParams =
  { kind: 'census'; root: Hex; size: number } | { kind: 'csp'; cspPk: Hex; maxVoters: number };

/** Every field of the organizer-signed `ElectionParams`. */
export interface ElectionParams {
  version: number;
  electionId: Hex;
  organizerNonce: Hex;
  nu: number;
  theta: number;
  quorumQ: number;
  numFields: number;
  maxValue: DecimalString;
  start: Timestamp;
  end: Timestamp;
  flags: number;
  organizerPk: Hex;
  eligibility: EligibilityParams;
  ballotRules: Hex;
  committee: Hex[];
}

export interface CommitteeMember {
  wardenId: Hex;
  displayName: string;
}

/** `GET /elections/{electionId}`. */
export interface ElectionDetail extends ElectionSummary {
  params: ElectionParams;
  /** The canonical params bytes the organizer signed. */
  paramsHex: Hex;
  failure: FailureKind | null;
  committee: CommitteeMember[];
  keySetDigest: Hex | null;
  logHead: Hex | null;
  manifestHead: Hex | null;
  quarantinedCount: number;
  excludedCount: number;
  complaintCount: number;
}

export interface ElectionList {
  elections: ElectionSummary[];
  pagination: Pagination;
}

/** One log entry: a batch of `k` packages with its custody certificate. */
export interface Batch {
  batchNo: number;
  prevHead: Hex;
  /** Digest of the batch's package digests. */
  dB: Hex;
  k: number;
  logHead: Hex;
  signerCount: number;
}

/** `GET /elections/{electionId}/batches/{batchNo}`. */
export interface BatchDetail extends Batch {
  /** Committee indices of the certificate's signers. */
  signers: number[];
}

export interface BatchList {
  batches: Batch[];
  pagination: Pagination;
}

/** One logged package of a batch. */
export interface BatchBallot {
  pkgDigest: Hex;
  voterId: Hex;
  castAt: Timestamp;
  /** Length of the stored public package, in bytes. */
  sizeBytes: number;
  /** Another logged package of the same voter has a higher `(castAt, batchNo, position)` rank. */
  superseded: boolean;
  /** `null` before an exclusion set or freeze exists. */
  excluded: boolean | null;
  /** `null` before the election is finished. */
  counted: boolean | null;
}

export interface BatchBallotList {
  ballots: BatchBallot[];
  pagination: Pagination;
}

export type BallotStatus = 'logged' | 'quarantined' | 'rejected' | 'unknown';

/** The header fields of a logged package. */
export interface BallotHeader {
  electionId: Hex;
  voterId: Hex;
  nonce: Hex;
  weight: DecimalString;
  castAt: Timestamp;
}

/** `GET /elections/{electionId}/ballots/{pkgDigest}`; fields beyond `status` depend on it. */
export interface Ballot {
  status: BallotStatus;
  pkgDigest: Hex;
  batchNo?: number;
  position?: number;
  voterId?: Hex;
  castAt?: Timestamp;
  sizeBytes?: number;
  header?: BallotHeader;
  /** Per-warden digests of the delivery ciphertexts (`cd_i`), never the ciphertexts. */
  cds?: Hex[];
  superseded?: boolean;
  excluded?: boolean | null;
  counted?: boolean | null;
  /** Committee index of the warden whose complaint rejected the package. */
  rejectedBy?: number;
  complaintProofDigest?: Hex;
}

export type Consistency = 'consistent' | 'no_cross_check';

export interface PartialSum {
  /** Committee index of the warden. */
  index: number;
  sums: DecimalString[];
  countedSetDigest: Hex;
}

/** `GET /elections/{electionId}/result`. */
export interface ElectionResult {
  state: ElectionState;
  /** One total per field, or `null` while there is no tally. */
  tally: DecimalString[] | null;
  consistency: Consistency | null;
  partials: PartialSum[];
  /** Wardens that declared they will not report. */
  abstains: { index: number }[];
  excludedCount: number;
  exclusionDigest: Hex | null;
  /** Verified elections: the frozen counted set, its commitment sums and the freeze signers. */
  countedSetDigest: Hex | null;
  sumsDigest: Hex | null;
  freezeReady: number[] | null;
  freezeAcks: number[] | null;
}

export interface ExclusionList {
  /** Digests of the excluded packages. */
  exclusions: Hex[];
  pagination: Pagination;
}

export type ComplaintKind = 'seed' | 'malformed';

export interface Complaint {
  /** Committee index of the complaining warden. */
  index: number;
  pkgDigest: Hex;
  proofDigest: Hex;
  kind: ComplaintKind;
  packageStatus: 'excluded' | 'logged';
}

export interface ComplaintList {
  complaints: Complaint[];
  pagination: Pagination;
}

/** One row of the hub's registry. Informational: never a trust anchor. */
export interface Warden {
  wardenId: Hex;
  slhPk: Hex;
  displayName: string;
  connected: boolean;
}

export interface WardenList {
  wardens: Warden[];
  pagination: Pagination;
}

export type SearchHit =
  { type: 'election'; electionId: Hex } | { type: 'ballot'; electionId: Hex; pkgDigest: Hex };

export interface SearchResult {
  hits: SearchHit[];
}

export interface ElectionListParams extends PageParams {
  state?: ElectionState;
  /** Organizer public key, hex. */
  organizer?: string;
}
