import {
  BallotError,
  BallotSubmissionError,
  HubApiError,
  HubDecodeError,
  VerificationError,
  type BatchErrorEntry,
} from '../errors';
import { withRetry } from '../hub/retry';
import type { Lease } from '../runtime/work';
import { electionRoute, type OpenedKeySet } from './build';
import type { CertifiedJson, PackageStatusJson, SubmittedJson, VoterContext } from './context';
import type { BuiltBallot, CastOptions, CastProgress, CastResult } from './types';

/** The public recovery information of the latest signed ballot of a call (SDK spec §5 step 6). */
export interface Recovery {
  ballot?: { built: BuiltBallot; recast: boolean; sent: boolean };
  attempts: number;
}

/** A failure once a ballot is signed: its receipt and whether a POST may have reached the hub. */
export const submissionError = (recovery: Recovery, err: unknown): unknown => {
  const current = recovery.ballot;
  if (!current || err instanceof BallotSubmissionError) return err;
  return new BallotSubmissionError({
    receipt: current.built.receipt,
    castAt: current.built.castAt,
    recast: current.recast,
    outcome: current.sent ? 'unknown' : 'not_submitted',
    cause: err,
  });
};

/** Checks a batch for one digest; the voter service caches the answers per batch. */
export type Certify = (
  lease: Lease,
  opened: OpenedKeySet,
  batchNo: number,
  pkgDigest: string
) => Promise<CertifiedJson>;

/** The outcome of one ballot's submission: a result, or a `CastAtBehind` asking for a recast. */
export type Submitted = { result: CastResult } | { behind: number };

const admissionOf = (err: unknown): BatchErrorEntry | undefined =>
  err instanceof HubApiError && err.hubCode === 'BatchRejected'
    ? (err.batchErrors.find(e => e.position === 0) ?? err.batchErrors[0])
    : undefined;

/**
 * Steps 6 to 8 and 10 for one signed ballot: `onBuilt`, then the POST under the retry policy,
 * the certificate checked against the trusted list, `DuplicatePackage` resolved through the
 * package route and a `CastAtBehind` handed back for the caller to recast or refuse.
 */
export const submitBallotIn = async (
  ctx: VoterContext,
  lease: Lease,
  opened: OpenedKeySet,
  built: BuiltBallot,
  step: {
    recast: boolean;
    recovery: Recovery;
    options: CastOptions;
    progress: (event: CastProgress) => void;
    certify: Certify;
  }
): Promise<Submitted> => {
  const { recovery, progress } = step;
  const current = { built, recast: step.recast, sent: false };
  recovery.ballot = current;
  lease.signal.throwIfAborted();
  await step.options.onBuilt?.(built);

  const id = built.electionId;
  const route = `${electionRoute(id)}/batches`;
  const body = await lease.call('submit_request', [id, built.envelope]);
  const log = { electionId: id, pkgDigest: built.pkgDigest };
  const outcome = (fields: Partial<CastResult>): { result: CastResult } => ({
    result: {
      receipt: built.receipt,
      pkgDigest: built.pkgDigest,
      castAt: built.castAt,
      status: 'logged',
      batchNo: null,
      logHead: null,
      signers: [],
      recast: step.recast,
      attempts: recovery.attempts,
      ...fields,
    },
  });

  let answer: Uint8Array;
  let tries = 0;
  try {
    answer = await withRetry(
      n => {
        lease.signal.throwIfAborted();
        tries = n;
        recovery.attempts += 1;
        current.sent = true;
        progress({ stage: 'submitting', attempt: n });
        return ctx.transport.post(route, body, { signal: lease.signal, timeoutMs: ctx.submitMs });
      },
      {
        ...ctx.retry,
        signal: lease.signal,
        sleep: ctx.sleep,
        jitter: ctx.jitter,
        onRetry: (err, waitMs, attempt) => {
          const hubCode = err instanceof HubApiError ? err.hubCode : '';
          ctx.logger.warn('ballot retry', { ...log, attempt, waitMs: Math.round(waitMs), hubCode });
          progress({ stage: 'retrying', attempt, waitMs });
        },
      }
    );
  } catch (err) {
    const refused = admissionOf(err);
    if (!refused) throw err;
    ctx.logger.info('ballot refused', { ...log, attempt: tries, hubCode: refused.error });
    switch (refused.error) {
      case 'Quarantined':
        return outcome({ status: 'quarantined' });
      case 'CastAtBehind':
        if (refused.min === undefined) throw new BallotError('CastAtBehind');
        return { behind: refused.min };
      case 'DuplicatePackage':
        // The same envelope can only repeat itself: its fate is read back, never assumed.
        return outcome(await resolveDuplicate(ctx, lease, opened, built, step));
      default:
        throw new BallotError(refused.error, { min: refused.min });
    }
  }

  progress({ stage: 'certifying' });
  const submitted = JSON.parse(
    await lease.call('submit_response', [opened.keys, built.envelope, answer, opened.trusted], {
      route,
    })
  ) as SubmittedJson;
  if (submitted.pkgDigest !== built.pkgDigest) {
    throw new VerificationError('certificate', 'the certificate is not for this ballot');
  }
  ctx.logger.info('ballot logged', { ...log, batchNo: submitted.batchNo });
  return outcome({
    batchNo: submitted.batchNo,
    logHead: submitted.logHead,
    signers: submitted.signers,
  });
};

/** §5 step 8: the package route's fate; `logged` only with a certificate that verifies. */
const resolveDuplicate = async (
  ctx: VoterContext,
  lease: Lease,
  opened: OpenedKeySet,
  built: BuiltBallot,
  step: { progress: (event: CastProgress) => void; certify: Certify }
): Promise<Partial<CastResult>> => {
  const route = `${electionRoute(built.electionId)}/packages/${built.pkgDigest}`;
  const bytes = await ctx.transport.get(route, { signal: lease.signal });
  const status = JSON.parse(
    await lease.call('decode_package_status', [bytes], { route })
  ) as PackageStatusJson;
  switch (status.fate) {
    case 'logged': {
      if (status.batchNo === null)
        throw new HubDecodeError(route, 'a logged package without batch');
      step.progress({ stage: 'certifying' });
      const c = await step.certify(lease, opened, status.batchNo, built.pkgDigest);
      return { status: 'logged', batchNo: c.batchNo, logHead: c.logHead, signers: c.signers };
    }
    case 'quarantined':
      return { status: 'quarantined' };
    case 'rejected':
      throw new BallotError('rejected', { rejectedBy: status.rejectedBy ?? undefined });
    default:
      throw new BallotError('DuplicatePackage');
  }
};
