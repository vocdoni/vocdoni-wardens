import type { CallOptions } from '../config';
import { BallotError, InvalidInputError } from '../errors';
import { parseReceipt } from '../receipt/receipt';
import { trustFor, type TrustedCall } from '../trust/rules';
import type { Hex } from '../types';
import { hexToBytes } from '../utils/hex';
import { openKeySet, planBallot, signBallot } from './build';
import type { EnvelopeJson, VoterContext } from './context';
import { ballotInputs, type BallotInputs } from './inputs';
import { ballotStatus, CertifyCache, watchStatus } from './status';
import { submissionError, submitBallotIn, type Certify, type Recovery } from './submit';
import type {
  BallotConfig,
  BallotStatusInfo,
  BallotWaitOptions,
  BuiltBallot,
  CastOptions,
  CastResult,
  VoterService as VoterServiceApi,
} from './types';
import { emitter, publicKeyOf, requireSigner, safeNumber } from './util';

/**
 * Builds, signs and submits ballots and follows their fate (SDK spec §5). A build runs in the
 * SDK's `work` instance under one operation, which is recycled afterwards; hub data is checked
 * against the trusted list before anything is encrypted to it.
 */
export class VoterService implements VoterServiceApi {
  private readonly certified = new CertifyCache();
  private readonly certify: Certify;

  constructor(private readonly ctx: VoterContext) {
    this.certify = (lease, opened, batchNo, digest) =>
      this.certified.certify(ctx, lease, opened, batchNo, digest);
  }

  /** `H("voter-id", publicKey)` of the configured signer. */
  async getVoterId(): Promise<Hex> {
    this.ctx.requireInit('getVoterId');
    const signer = requireSigner(this.ctx.signer, 'getVoterId');
    return this.ctx.call('voter_id', [await publicKeyOf(signer)]);
  }

  /**
   * Steps 1 to 5 of §5: the key set, the policy and the weight checked in WASM, then the package
   * (and its proof) and the signature. Nothing is sent; `onBuilt` is not called.
   */
  async buildBallot(config: BallotConfig, options: CastOptions = {}): Promise<BuiltBallot> {
    const inputs = this.inputs('buildBallot', config);
    const signer = requireSigner(this.ctx.signer, 'buildBallot');
    const progress = emitter(options.onProgress, this.ctx.logger);
    try {
      return await this.ctx.work().operation(
        async lease => {
          const plan = await planBallot(this.ctx, lease, signer, inputs, progress);
          return signBallot(this.ctx, lease, signer, plan, progress);
        },
        { signal: options.signal, recycle: true }
      );
    } finally {
      inputs.votes.fill(0n);
    }
  }

  /**
   * Sends a built ballot alone, after opening its election's key set pinned to the receipt's
   * params and checking the envelope against it. It never signs: `CastAtBehind` is thrown.
   */
  async submitBallot(ballot: BuiltBallot, options: CastOptions = {}): Promise<CastResult> {
    this.ctx.requireInit('submitBallot');
    trustFor('submitBallot', this.ctx.trustedWardens !== undefined);
    if (typeof ballot !== 'object' || ballot === null || !(ballot.envelope instanceof Uint8Array)) {
      throw new InvalidInputError('ballot', 'a built ballot with its envelope bytes is expected');
    }
    const receipt = parseReceipt(ballot.receipt);
    const envelope = new Uint8Array(ballot.envelope);
    const progress = emitter(options.onProgress, this.ctx.logger);
    const recovery: Recovery = { attempts: 0 };
    try {
      return await this.ctx.work().operation(
        async lease => {
          progress({ stage: 'key-set' });
          const opened = await openKeySet(this.ctx, lease, receipt.electionId, {
            thetaRule: false,
            expectedParams: hexToBytes(receipt.paramsHex),
          });
          const described = JSON.parse(
            await lease.call('envelope_describe', [envelope, opened.keys])
          ) as EnvelopeJson;
          if (described.pkgDigest !== receipt.pkgDigest) {
            throw new InvalidInputError('ballot', "the envelope is not the receipt's ballot");
          }
          const built: BuiltBallot = {
            electionId: described.electionId,
            pkgDigest: described.pkgDigest,
            voterId: described.voterId,
            castAt: safeNumber(described.castAt, 'castAt'),
            weight: BigInt(described.weight),
            envelope,
            proofBytes: described.proofBytes,
            receipt,
          };
          const out = await submitBallotIn(this.ctx, lease, opened, built, {
            recast: false,
            recovery,
            options,
            progress,
            certify: this.certify,
          });
          if ('behind' in out) throw new BallotError('CastAtBehind', { min: out.behind });
          return out.result;
        },
        { signal: options.signal }
      );
    } catch (err) {
      throw submissionError(recovery, err);
    }
  }

  /**
   * `buildBallot`, then the submission of §5 steps 6 to 10: `onBuilt` before each first POST,
   * retries of the same envelope, at most one recast after `CastAtBehind`, its `min` bounded.
   * Once a ballot is signed every failure is a `BallotSubmissionError` with its receipt.
   */
  async castBallot(config: BallotConfig, options: CastOptions = {}): Promise<CastResult> {
    const inputs = this.inputs('castBallot', config);
    const signer = requireSigner(this.ctx.signer, 'castBallot');
    const progress = emitter(options.onProgress, this.ctx.logger);
    const recovery: Recovery = { attempts: 0 };
    try {
      return await this.ctx.work().operation(
        async lease => {
          const plan = await planBallot(this.ctx, lease, signer, inputs, progress);
          const step = { recovery, options, progress, certify: this.certify };
          const first = await signBallot(this.ctx, lease, signer, plan, progress);
          const out = await submitBallotIn(this.ctx, lease, plan.opened, first, {
            ...step,
            recast: false,
          });
          if (!('behind' in out)) return out.result;

          progress({ stage: 'recasting' });
          // WASM refuses a `min` past end + CLOCK_SKEW or the clock + CLOCK_SKEW, unsigned.
          const again = await signBallot(this.ctx, lease, signer, plan, progress, out.behind);
          const second = await submitBallotIn(this.ctx, lease, plan.opened, again, {
            ...step,
            recast: true,
          });
          if ('behind' in second) throw new BallotError('CastAtBehind', { min: second.behind });
          return second.result;
        },
        { signal: options.signal, recycle: true }
      );
    } catch (err) {
      throw submissionError(recovery, err);
    } finally {
      inputs.votes.fill(0n);
    }
  }

  /**
   * The fate of a package from the protocol route, refined to superseded, excluded or counted by
   * the explorer route. With `certify` (default) a logged package's custody certificate is
   * verified once per batch, and a failure throws; the rest is the hub's word.
   */
  async getBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options: CallOptions & { certify?: boolean } = {}
  ): Promise<BallotStatusInfo> {
    const certify = this.statusCall('getBallotStatus', options.certify);
    return ballotStatus(this.ctx, this.certified, electionId, pkgDigest, {
      certify,
      signal: options.signal,
    });
  }

  /** Yields each change until the target, `rejected`, `superseded`, `excluded` or the timeout. */
  async *watchBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options: BallotWaitOptions = {}
  ): AsyncGenerator<BallotStatusInfo> {
    const certify = this.statusCall('watchBallotStatus', options.certify);
    yield* watchStatus(this.ctx, this.certified, electionId, pkgDigest, { ...options, certify });
  }

  /** The last status of {@link watchBallotStatus}. */
  async waitForBallotStatus(
    electionId: Hex,
    pkgDigest: Hex,
    options: BallotWaitOptions = {}
  ): Promise<BallotStatusInfo> {
    const certify = this.statusCall('waitForBallotStatus', options.certify);
    let last: BallotStatusInfo | undefined;
    for await (const status of watchStatus(this.ctx, this.certified, electionId, pkgDigest, {
      ...options,
      certify,
    })) {
      last = status;
    }
    return last as BallotStatusInfo;
  }

  private inputs(call: 'buildBallot' | 'castBallot', config: BallotConfig): BallotInputs {
    this.ctx.requireInit(call);
    trustFor(call, this.ctx.trustedWardens !== undefined);
    return ballotInputs(config);
  }

  private statusCall(call: TrustedCall, certify: unknown): boolean {
    this.ctx.requireInit(call);
    if (certify !== undefined && typeof certify !== 'boolean') {
      throw new InvalidInputError('certify', 'certify must be a boolean');
    }
    trustFor(call, this.ctx.trustedWardens !== undefined, { certify: certify !== false });
    return certify !== false;
  }
}
