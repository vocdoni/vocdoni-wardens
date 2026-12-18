import type { ElectionState, FailureKind } from '../api/types';
import type { CallOptions, WaitOptions } from '../config';
import type { MetadataDraft } from '../metadata';
import type { Hex, UnixSeconds } from '../types';
import type { Report, VerifyOptions } from '../verifier/types';

export type { ElectionState, FailureKind };

/** A voter of a census election: an id or a public key, with a weight (default 1). */
export type CensusVoter = ({ voterId: Hex } | { publicKey: Uint8Array | Hex }) & {
  weight?: bigint | number;
};

/** The rules a verified ballot proves it follows. */
export interface BallotMode {
  numFields: number;
  minValue: bigint;
  maxValue: bigint;
  uniqueValues: boolean;
  costExponent: number;
  maxValueSum: bigint;
  minValueSum: bigint;
  costFromWeight: boolean;
  weighted: boolean;
}

export interface ElectionConfig {
  nu: number;
  theta: number;
  quorumQ: number;
  /** Warden ids; default: this hub's connected wardens that are in the trusted list, ascending, first nu. */
  committee?: readonly Hex[];
  /** Default false. */
  allowThetaOne?: boolean;
  /** Default: the clock. */
  start?: Date | UnixSeconds;
  end: Date | UnixSeconds;
  eligibility:
    | { type: 'census'; voters: readonly CensusVoter[] }
    | { type: 'csp'; cspPublicKey: Uint8Array | Hex; maxVoters: number };
  /** Required unless `metadata` lays out the stock ballot; with `metadata` it must match. */
  ballot?:
    | { type: 'stock'; numFields: number; maxValue: bigint | number }
    | { type: 'verified'; mode: BallotMode; maxWeight: bigint | number };
  /**
   * The election's description (createElection only): built with a fresh salt, bound to the id
   * through the nonce, checked against the params before anything is sent, uploaded after.
   */
  metadata?: MetadataDraft;
  /** 32-byte hex; default random. `buildMetadata`'s nonce binds a description to the id. */
  organizerNonce?: Hex;
}

/** An invitation for a mail gate: the address and the voter key seed its link carries. */
export interface GateInvitation {
  email: string;
  seed: Uint8Array | Hex;
}

/** Every `ElectionParams` field; u64 values as bigint. */
export interface ElectionParamsInfo {
  version: number;
  electionId: Hex;
  organizerNonce: Hex;
  nu: number;
  theta: number;
  quorumQ: number;
  numFields: number;
  maxValue: bigint;
  start: bigint;
  end: bigint;
  /** Bit 0: θ = 1 allowed; bit 1: verified. */
  flags: number;
  organizerPk: Hex;
  eligibility:
    | { type: 'census'; root: Hex; size: number }
    | { type: 'csp'; cspPublicKey: Hex; maxVoters: number };
  ballotRules: Hex;
  committee: Hex[];
}

export interface PolicyFile {
  electionId: Hex;
  /** `<electionId>.policy`. */
  fileName: string;
  /** `StarkElectionParams::encode()`, at most 8,192 bytes. */
  bytes: Uint8Array;
  /** Computed in WASM. */
  sha256: Hex;
  /** The params' `ballot_rules`. */
  rulesDigest: Hex;
  policyDigest: Hex;
}

/** A draft election: nothing sent yet. `paramsHex`, `census` and `policy.bytes` are authoritative. */
export interface PreparedElection {
  electionId: Hex;
  params: ElectionParamsInfo;
  /** The canonical params, which the organizer signs. */
  paramsHex: Hex;
  /** Postcard `Vec<CensusEntry>`, sorted; the empty vector in CSP mode. */
  census: Uint8Array;
  /** Present exactly when the election is verified. */
  policy: PolicyFile | null;
}

export type CreateStage =
  'policy-install' | 'policy-wait' | 'warden-delay' | 'signing' | 'submitting';

export interface CreateOptions extends CallOptions {
  /** Awaited after preparation and before the hook, the signature and the POST (createElection only). */
  onPrepared?: (prepared: PreparedElection) => void | Promise<void>;
  /** Puts the policy file in the policy directory of the hub and of every committee warden. */
  installPolicy?: (policy: PolicyFile) => Promise<void>;
  /** Default 30_000: how long the hub may take to serve the policy. */
  policyTimeoutMs?: number;
  /** Default 10_000: two default warden rescans. A heuristic, not an acknowledgement. */
  wardenPolicyDelayMs?: number;
  /** Synchronous; an exception it throws is logged and ignored. */
  onProgress?: (stage: CreateStage) => void;
}

export interface CreatedElection {
  electionId: Hex;
  params: ElectionParamsInfo;
  paramsHex: Hex;
  state: ElectionState;
  /** With `metadata`: the document's bytes. */
  metadata?: Uint8Array;
  /** With `metadata`: false when the hub did not take it; the election is then unnamed. */
  metadataUploaded?: boolean;
}

export interface ReadyElection {
  electionId: Hex;
  params: ElectionParamsInfo;
  paramsHex: Hex;
  keySetDigest: Hex;
}

/** An election's state as the hub states it. */
export interface ElectionStateInfo {
  electionId: Hex;
  state: ElectionState;
  failure: FailureKind | null;
  trust: 'hub';
}

export interface WaitForReadyOptions extends WaitOptions {
  /** The params the key set must carry; default: those this SDK created, if any. */
  expectedParamsHex?: Hex;
}

export interface WaitForResultOptions extends WaitOptions {
  /** Then run verifyElection and return its report with the result. Default false. */
  verify?: boolean | VerifyOptions;
}

export interface ElectionResultInfo {
  electionId: Hex;
  state: 'finished' | 'failed';
  failure: FailureKind | null;
  /** As published: per field (stock) or per lane (verified). */
  tally: bigint[] | null;
  /** Verified elections with a trusted list: the per-field sums, decoded with the authenticated policy; else null. */
  fieldTally: bigint[] | null;
  consistency: 'consistent' | 'noCrossCheck' | null;
  partials: number[];
  abstains: number[];
  /**
   * 'hub': as the hub states it. 'verified': a check against the trusted list gave `verified`
   * and its tally equals the published one; a self-consistency check never does.
   */
  trust: 'hub' | 'verified';
  report: Report | null;
}

export interface OrganizerService {
  prepareElection(config: ElectionConfig, options?: CallOptions): Promise<PreparedElection>;
  submitElection(
    prepared: PreparedElection,
    options?: Omit<CreateOptions, 'onPrepared'>
  ): Promise<CreatedElection>;
  createElection(config: ElectionConfig, options?: CreateOptions): Promise<CreatedElection>;
  watchElection(electionId: Hex, options?: WaitOptions): AsyncGenerator<ElectionStateInfo>;
  waitForReady(electionId: Hex, options?: WaitForReadyOptions): Promise<ReadyElection>;
  closeElection(electionId: Hex, options?: CallOptions): Promise<ElectionStateInfo>;
  /** Uploads the description again when `createElection` reported `metadataUploaded: false`. */
  uploadMetadata(electionId: Hex, bytes: Uint8Array, options?: CallOptions): Promise<boolean>;
  extendTallyDeadline(
    electionId: Hex,
    tallyDeadline: Date | UnixSeconds,
    options?: CallOptions
  ): Promise<{ tallyDeadline: UnixSeconds }>;
  waitForResult(electionId: Hex, options?: WaitForResultOptions): Promise<ElectionResultInfo>;
  /** The organizer's signature over a gate invitation request (SPEC.md "Gate"). */
  signGateInvitations(
    electionId: Hex,
    invitations: readonly GateInvitation[],
    options?: CallOptions
  ): Promise<Uint8Array>;
}
