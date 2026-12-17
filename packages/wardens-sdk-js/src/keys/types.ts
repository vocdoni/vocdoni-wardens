import type { Hex, UnixSeconds } from '../types';

/** What a request asks a signer to sign; each purpose has one protocol tag. */
export type SignPurpose =
  | 'create-election'
  | 'close-election'
  | 'extend-tally-deadline'
  | 'csp-credential'
  | 'ballot'
  | 'gate-invitations';

interface SignRequestBase {
  electionId: Hex;
  /** The protocol's signature tag and body; message = signing_message(tag, body). */
  tag: string;
  body: Uint8Array;
  message: Uint8Array;
}

/** A request to sign. Every field is untrusted until `checkSignRequest` (or the signer) checks it. */
export type SignRequest =
  | (SignRequestBase & { purpose: 'create-election' }) // body: canonical params
  | (SignRequestBase & { purpose: 'close-election' }) // body: election_id || issued_at
  | (SignRequestBase & { purpose: 'extend-tally-deadline' }) // body: election_id || deadline
  | (SignRequestBase & { purpose: 'csp-credential' }) // body: eid || voter_id || weight
  | (SignRequestBase & { purpose: 'gate-invitations' }) // body: eid || H(invitation list)
  | (SignRequestBase & {
      purpose: 'ballot'; // body: pkgDigest
      /** The canonical public form of the package and the params it was built for. */
      publicPackage: Uint8Array;
      paramsHex: Hex;
    });

/** What `checkSignRequest` derived from the signed bytes, for display and policy. */
export interface SignRequestInfo {
  purpose: SignPurpose;
  electionId: Hex;
  /** Close. */
  issuedAt?: UnixSeconds;
  /** Extend. */
  tallyDeadline?: UnixSeconds;
  /** Ballot and credential. */
  voterId?: Hex;
  weight?: bigint;
  /** Ballot. */
  castAt?: UnixSeconds;
  pkgDigest?: Hex;
}

/**
 * An ML-DSA-65 key (FIPS 204, pure, empty context). Treat every request field as untrusted: check
 * it as `checkSignRequest` does and show only what it derives. Approving a ballot is blind: it
 * binds the package and the election, not the choices a page displays (SDK spec §2).
 */
export interface WardensSigner {
  readonly algorithm: 'ML-DSA-65';
  /** The 1,952-byte verifying key. */
  getPublicKey(): Promise<Uint8Array>;
  /** The 3,309-byte signature of `request.message`. */
  sign(request: SignRequest): Promise<Uint8Array>;
}
