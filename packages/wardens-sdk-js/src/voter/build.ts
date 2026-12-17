import { ElectionNotReadyError, HubApiError, HubHttpError, InvalidInputError } from '../errors';
import { MAX_POLICY_BYTES } from '../hub/transport';
import { readClock } from '../config';
import type { SignRequest, WardensSigner } from '../keys/types';
import type { HandleRef } from '../runtime/protocol';
import type { Lease } from '../runtime/work';
import { hexToBytes } from '../utils/hex';
import type { BallotSigningJson, KeySetJson, VoterContext } from './context';
import type { BallotInputs } from './inputs';
import type { BuiltBallot, CastProgress } from './types';
import { publicKeyOf, safeNumber, signWith } from './util';

/** A key set opened in the operation's instance, with the trusted set it was checked against. */
export interface OpenedKeySet {
  keys: HandleRef<'KeySet'>;
  trusted: HandleRef<'TrustedSet'>;
  info: KeySetJson;
}

export const electionRoute = (id: string) => `/v1/elections/${id}`;

/**
 * Step 1: `GET /v1/elections/{id}` and `keyset_open`, the key set against the trusted list and
 * the organizer's signature (and the voter's θ rule when building); no key set is not ready.
 */
export const openKeySet = async (
  ctx: VoterContext,
  lease: Lease,
  electionId: string,
  pins: {
    thetaRule: boolean;
    allowThetaOne?: boolean;
    expectedParams?: Uint8Array | null;
    expectedOrganizer?: Uint8Array | null;
  }
): Promise<OpenedKeySet> => {
  const trusted = await lease.call('trusted_parse', [ctx.trustedWardens ?? '']);
  const route = electionRoute(electionId);
  const bytes = await ctx.transport.get(route, { signal: lease.signal });
  const keys = await lease.call(
    'keyset_open',
    [
      bytes,
      electionId,
      trusted,
      pins.thetaRule,
      pins.allowThetaOne ?? false,
      pins.expectedParams ?? null,
      pins.expectedOrganizer ?? null,
    ],
    { route }
  );
  const info = JSON.parse(await lease.call('KeySet.describe', [keys])) as KeySetJson;
  return { keys, trusted, info };
};

const notFound = (err: unknown) =>
  (err instanceof HubApiError && err.hubCode === 'NotFound') ||
  (err instanceof HubHttpError && err.status === 404);

/** Everything a ballot of this voter needs besides its time: kept for a recast. */
export interface BallotPlan {
  opened: OpenedKeySet;
  policy: HandleRef<'Policy'> | null;
  voterPk: Uint8Array;
  weight: bigint;
  credential: Uint8Array | null;
  votes: BigUint64Array;
}

/** Steps 1 to 3 of `buildBallot`: key set, policy and weight, all checked in WASM. */
export const planBallot = async (
  ctx: VoterContext,
  lease: Lease,
  signer: WardensSigner,
  inputs: BallotInputs,
  progress: (event: CastProgress) => void
): Promise<BallotPlan> => {
  const id = inputs.electionId;
  progress({ stage: 'key-set' });
  const opened = await openKeySet(ctx, lease, id, {
    thetaRule: true,
    allowThetaOne: inputs.allowThetaOne,
    expectedParams: inputs.expectedParams,
    expectedOrganizer: inputs.expectedOrganizer,
  });
  const { keys, info } = opened;

  let policy: HandleRef<'Policy'> | null = null;
  if (info.verified) {
    progress({ stage: 'policy' });
    let bytes = inputs.policy;
    if (!bytes) {
      try {
        bytes = await ctx.transport.get(`${electionRoute(id)}/policy`, {
          maxBytes: MAX_POLICY_BYTES,
          signal: lease.signal,
        });
      } catch (err) {
        if (notFound(err)) throw new ElectionNotReadyError('policy');
        throw err;
      }
    }
    policy = await lease.call('policy_open', [bytes, keys]);
  } else if (inputs.policy) {
    throw new InvalidInputError('policy', 'an unverified election has no policy');
  }

  progress({ stage: 'weight' });
  const voterPk = await publicKeyOf(signer);
  let weight: bigint;
  if (info.csp) {
    if (!inputs.credential) {
      throw new InvalidInputError('credential', "a CSP election needs the voter's credential");
    }
    weight = await lease.call('credential_open', [inputs.credential, keys, voterPk]);
    if (inputs.weight !== undefined && inputs.weight !== weight) {
      throw new InvalidInputError('weight', "the weight is not the credential's");
    }
  } else if (inputs.credential) {
    throw new InvalidInputError('credential', 'a census election takes no credential');
  } else if (!info.verified || inputs.weight !== undefined) {
    // Stock ballots weigh 1; ballot_prepare refuses any other weight.
    weight = inputs.weight ?? 1n;
  } else {
    const voterId = await lease.call('voter_id', [voterPk]);
    const route = `${electionRoute(id)}/census`;
    const census = await ctx.transport.get(route, { signal: lease.signal });
    weight = await lease.call('census_weight', [census, keys, voterId], { route });
  }
  return { opened, policy, voterPk, weight, credential: inputs.credential, votes: inputs.votes };
};

/**
 * Steps 4 and 5: `cast_at` (with a recast's untrusted `min`, bounded in WASM), the package and,
 * for a verified election, its proof; then the voter's signature, checked by `finish`.
 */
export const signBallot = async (
  ctx: VoterContext,
  lease: Lease,
  signer: WardensSigner,
  plan: BallotPlan,
  progress: (event: CastProgress) => void,
  min: number | null = null
): Promise<BuiltBallot> => {
  const { keys, info } = plan.opened;
  const now = BigInt(readClock(ctx.clock));
  const castAt = await lease.call('cast_at', [keys, now, min === null ? null : BigInt(min)]);
  progress({ stage: 'building' });
  let pending: HandleRef<'PendingBallot'>;
  if (plan.policy) {
    progress({ stage: 'proving' });
    pending = await lease.call('ballot_prepare_verified', [
      keys,
      plan.policy,
      plan.voterPk,
      plan.votes,
      plan.weight,
      castAt,
      plan.credential,
    ]);
  } else {
    pending = await lease.call('ballot_prepare', [
      keys,
      plan.voterPk,
      plan.votes,
      plan.weight,
      castAt,
      plan.credential,
    ]);
  }
  try {
    progress({ stage: 'signing' });
    const signing = JSON.parse(
      await lease.call('PendingBallot.signing', [pending])
    ) as BallotSigningJson;
    const request: SignRequest = {
      purpose: 'ballot',
      electionId: signing.electionId,
      tag: signing.tag,
      body: hexToBytes(signing.body),
      message: hexToBytes(signing.message),
      publicPackage: await lease.call('PendingBallot.public_package', [pending]),
      paramsHex: signing.paramsHex,
    };
    const sig = await signWith(signer, request);
    const envelope = await lease.call('PendingBallot.finish', [pending, sig]);
    const receipt = {
      electionId: info.electionId,
      pkgDigest: signing.pkgDigest,
      paramsHex: signing.paramsHex,
    };
    return {
      electionId: info.electionId,
      pkgDigest: signing.pkgDigest,
      voterId: signing.voterId,
      castAt: safeNumber(signing.castAt, 'castAt'),
      weight: BigInt(signing.weight),
      envelope,
      proofBytes: signing.proofBytes,
      receipt,
    };
  } finally {
    // The package holds the private ciphertexts: dropped as soon as it is signed or abandoned.
    await lease.free(pending).catch(() => undefined);
  }
};
