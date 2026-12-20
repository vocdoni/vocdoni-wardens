import type { CallOptions, WaitOptions } from '../config';
import type { Receipt } from '../receipt/receipt';
import type { AdmissionErrorCode } from '../protocol/codes';
import type { Hex, UnixSeconds } from '../types';

/** One ballot to build (SDK spec §5). */
export interface BallotConfig {
  electionId: Hex;
  /** One value per field of the election's ballot mode (`encodeAnswers` gives them for a layout). */
  votes: readonly (bigint | number)[];
  /** CSP elections: the 3,381-byte credential. */
  credential?: Uint8Array | Hex;
  /** Census elections: the voter's census weight; default: read from the served census. */
  weight?: bigint | number;
  /** The election's policy bytes; default: fetched from the hub. Checked against the params. */
  policy?: Uint8Array;
  /** Pin the election: refuse params whose canonical bytes or organizer key differ. */
  expectedParamsHex?: Hex;
  expectedOrganizerKey?: Uint8Array | Hex;
  /** Accept a committee threshold θ of 1. Default false. */
  allowThetaOne?: boolean;
}

export type CastStage =
  | 'key-set'
  | 'policy'
  | 'weight'
  | 'building'
  | 'proving'
  | 'signing'
  | 'submitting'
  | 'retrying'
  | 'recasting'
  | 'certifying';

export interface CastProgress {
  stage: CastStage;
  attempt?: number;
  waitMs?: number;
}

export interface CastOptions extends CallOptions {
  /**
   * Awaited once per signed ballot (again after a CastAtBehind recast), before its first POST.
   * Store the ballot or at least its receipt here: it is the only way to follow a ballot whose
   * submission outcome stays unknown. A throw stops the cast before anything is sent.
   */
  onBuilt?: (ballot: BuiltBallot) => void | Promise<void>;
  /** Synchronous; an exception it throws is logged and ignored. */
  onProgress?: (event: CastProgress) => void;
}

/** A signed ballot. */
export interface BuiltBallot {
  electionId: Hex;
  pkgDigest: Hex;
  voterId: Hex;
  castAt: UnixSeconds;
  weight: bigint;
  /** postcard BallotEnvelope with the full-form package: holds the private delivery ciphertexts. */
  envelope: Uint8Array;
  /** Size of the ballot's validity proof. */
  proofBytes: number;
  receipt: Receipt;
}

export interface CastResult {
  receipt: Receipt;
  pkgDigest: Hex;
  castAt: UnixSeconds;
  /**
   * queued: stored by the hub, not yet logged (follow it with `waitForBallotStatus`). logged: a
   * custody certificate of q trusted wardens covers it. quarantined: held by the hub.
   */
  status: 'queued' | 'logged' | 'quarantined';
  batchNo: number | null;
  logHead: Hex | null;
  signers: number[];
  /** Signed again after CastAtBehind; `receipt` is the recast ballot's. */
  recast: boolean;
  /** POSTs sent in all, the recast's included. */
  attempts: number;
}

/** A ballot's fate (SDK spec §5 "Statuses"); the explorer DTO's `BallotLookupStatus` is a subset. */
export type BallotStatus =
  | 'unknown'
  | 'queued'
  | 'refused'
  | 'quarantined'
  | 'rejected'
  | 'logged'
  | 'superseded'
  | 'excluded'
  | 'counted';

export interface BallotStatusInfo {
  electionId: Hex;
  pkgDigest: Hex;
  status: BallotStatus;
  batchNo: number | null;
  position: number | null;
  rejectedBy: number | null;
  /** queued: an upper bound of the ballots ahead, the hub's poll hint and what holds it up. */
  queue: { ahead: number; retryAfterMs: number; blocked: 'heldCaps' | 'committee' | null } | null;
  /** refused: why the hub dropped it from its queue (`min` for `CastAtBehind`, unix seconds). */
  refused: { reason: AdmissionErrorCode; min: UnixSeconds | null } | null;
  /** True when the SDK verified the batch's custody certificate for this digest. */
  certified: boolean;
  /** Everything else here is the hub's statement. */
  trust: 'hub';
}

export interface BallotWaitOptions extends WaitOptions {
  /** Default 'logged'. */
  target?: 'logged' | 'counted';
  /** Default true. */
  certify?: boolean;
}

export interface VoterService {
  getVoterId(): Promise<Hex>;
  buildBallot(config: BallotConfig, options?: CastOptions): Promise<BuiltBallot>;
  /** Sends one built envelope as a batch of one; never signs again. */
  submitBallot(ballot: BuiltBallot, options?: CastOptions): Promise<CastResult>;
  castBallot(config: BallotConfig, options?: CastOptions): Promise<CastResult>;
  getBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options?: CallOptions & { certify?: boolean }
  ): Promise<BallotStatusInfo>;
  watchBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options?: BallotWaitOptions
  ): AsyncGenerator<BallotStatusInfo>;
  waitForBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options?: BallotWaitOptions
  ): Promise<BallotStatusInfo>;
}
