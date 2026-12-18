import type { ExplorerApi } from '../api/ExplorerApi';
import type { Logger } from '../config';
import type { Sleep } from '../hub/http';
import type { Jitter } from '../hub/retry';
import type { HubTransport } from '../hub/transport';
import type { WardensSigner } from '../keys/types';
import type { OpArgs, OpName, OpResult } from '../runtime/ops';
import type { WorkChannel } from '../runtime/work';
import type { UnixSeconds } from '../types';

/**
 * What the voter and CSP services take from their SDK (wired by the facade): its hub clients, its
 * `work` channel and helper instance, its signer, its trusted list and its settings.
 */
export interface VoterContext {
  readonly transport: HubTransport;
  readonly api: Pick<ExplorerApi, 'elections'>;
  /** The SDK's serialized `work` operations. */
  work(): Pick<WorkChannel, 'operation'>;
  /** A stateless call on the runtime's helper instance. */
  call<K extends OpName>(op: K, args: OpArgs<K>): Promise<OpResult<K>>;
  readonly signer?: WardensSigner;
  /** The configured trusted list's exact text, if any. */
  readonly trustedWardens?: string;
  readonly clock: () => UnixSeconds;
  readonly logger: Logger;
  readonly retry: { attempts: number; backoffMs: number };
  /** The timeout of `POST /batches`. */
  readonly submitMs: number;
  /** Throws `NotInitializedError` before `init()`. */
  requireInit(what: string): void;
  /** Test seams: the wait between tries and polls, the jitter draw and a millisecond clock. */
  readonly sleep?: Sleep;
  readonly jitter?: Jitter;
  readonly nowMs?: () => number;
}

/** `JSON.parse(KeySet.describe())`, the parts the voter reads. */
export interface KeySetJson {
  electionId: string;
  paramsHex: string;
  verified: boolean;
  csp: boolean;
  keySetDigest: string;
}

/** `JSON.parse(PendingBallot.signing())`: u64 values as decimal strings, bytes as hex. */
export interface BallotSigningJson {
  purpose: 'ballot';
  electionId: string;
  tag: string;
  body: string;
  message: string;
  paramsHex: string;
  pkgDigest: string;
  voterId: string;
  castAt: string;
  weight: string;
  proofBytes: number;
}

/** `JSON.parse(envelope_describe(...))`. */
export interface EnvelopeJson {
  electionId: string;
  paramsHex: string;
  pkgDigest: string;
  voterId: string;
  castAt: string;
  weight: string;
  proofBytes: number;
  credential: boolean;
}

/** One outcome of `JSON.parse(decode_submit_response(...))`, the hub's word. */
export interface SubmitOutcomeJson {
  outcome: 'queued' | 'alreadyQueued' | 'alreadyLogged' | 'refused';
  seq: number | null;
  batchNo: number | null;
  position: number | null;
  error: string | null;
  /** `CastAtBehind` only, a decimal string. */
  min?: string;
}

/** `JSON.parse(batch_certified(...))`. */
export interface CertifiedJson {
  batchNo: number;
  position: number;
  logHead: string;
  signers: number[];
}

/** `JSON.parse(decode_package_status(...))`. */
export interface PackageStatusJson {
  fate: 'unknown' | 'logged' | 'quarantined' | 'rejected' | 'queued' | 'refused';
  batchNo: number | null;
  position: number | null;
  nackedBy: number[] | null;
  rejectedBy: number | null;
  queued: {
    seq: number;
    ahead: number;
    sinceMs: number;
    retryAfterMs: number;
    blocked: 'heldCaps' | 'committee' | null;
  } | null;
  /** `min`: `CastAtBehind` only, a decimal string. */
  refused: { error: string; min?: string; atMs: number } | null;
}

/** `JSON.parse(credential_signing(...))`. */
export interface CredentialSigningJson {
  purpose: 'csp-credential';
  electionId: string;
  tag: string;
  body: string;
  message: string;
}
