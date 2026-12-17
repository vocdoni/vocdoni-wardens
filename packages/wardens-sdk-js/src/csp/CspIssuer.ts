import type { CallOptions } from '../config';
import { requireU64 } from '../integers';
import { parseCredential, parsePublicKey } from '../keys/serialize';
import type { SignRequest } from '../keys/types';
import type { Hex } from '../types';
import { hexToBytes, normalizeId } from '../utils/hex';
import type { CredentialSigningJson, VoterContext } from '../voter/context';
import { publicKeyOf, requireSigner, signWith } from '../voter/util';

/** What the CSP issuer takes from its SDK. */
export type CspContext = Pick<VoterContext, 'signer' | 'call' | 'requireInit'>;

/**
 * Signs CSP credentials with the SDK's signer as the CSP key (SDK spec §7). It signs and nothing
 * else: no condition, no one-credential-per-identity binding and no voter cap. A service that
 * issues to real people uses the Rust `csp` crate's `Issuer` with a durable store.
 */
export class CspIssuer {
  constructor(private readonly ctx: CspContext) {}

  /** Signs `eid || voter_id || weight` (default weight 1); the 3,381-byte credential. */
  async issueCredential(
    request: { electionId: Hex; voterId: Hex; weight?: bigint | number },
    options: CallOptions = {}
  ): Promise<Uint8Array> {
    this.ctx.requireInit('issueCredential');
    const electionId = normalizeId(request.electionId, 'electionId');
    const voterId = normalizeId(request.voterId, 'voterId');
    const weight = requireU64(request.weight ?? 1n, 'weight');
    const signer = requireSigner(this.ctx.signer, 'issueCredential');
    options.signal?.throwIfAborted();
    const signing = JSON.parse(
      await this.ctx.call('credential_signing', [electionId, voterId, weight])
    ) as CredentialSigningJson;
    const signRequest: SignRequest = {
      purpose: 'csp-credential',
      electionId: signing.electionId,
      tag: signing.tag,
      body: hexToBytes(signing.body),
      message: hexToBytes(signing.message),
    };
    options.signal?.throwIfAborted();
    const sig = await signWith(signer, signRequest);
    const cspKey = await publicKeyOf(signer);
    // `credential_assemble` verifies the signature under the CSP key before it returns bytes.
    return this.ctx.call('credential_assemble', [electionId, voterId, weight, sig, cspKey]);
  }

  /** The weight, after checking the credential against a CSP key, an election and a voter. */
  async verifyCredential(
    credential: Uint8Array | Hex,
    expect: { cspPublicKey: Uint8Array | Hex; electionId: Hex; voterId: Hex }
  ): Promise<bigint> {
    this.ctx.requireInit('verifyCredential');
    const bytes = parseCredential(credential);
    const cspKey = parsePublicKey(expect.cspPublicKey);
    const electionId = normalizeId(expect.electionId, 'electionId');
    const voterId = normalizeId(expect.voterId, 'voterId');
    return this.ctx.call('credential_verify', [bytes, cspKey, electionId, voterId]);
  }
}
