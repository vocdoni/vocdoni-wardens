import {
  ExplorerApiError,
  HubDecodeError,
  InvalidInputError,
  VerificationError,
  WaitTimeoutError,
} from '../errors';
import { isAdmissionErrorCode } from '../protocol/codes';
import { sleep as realSleep } from '../hub/http';
import { requireSafeUint } from '../integers';
import type { Lease } from '../runtime/work';
import { normalizeId } from '../utils/hex';
import { electionRoute, openKeySet, type OpenedKeySet } from './build';
import type { CertifiedJson, PackageStatusJson, VoterContext } from './context';
import type { BallotStatus, BallotStatusInfo, BallotWaitOptions } from './types';

/**
 * Custody certificates this SDK verified, per `(electionId, batchNo)` and digest: a batch is
 * fetched and checked once, later polls reuse the answer (SDK spec D15). Failures are not kept.
 */
export class CertifyCache {
  private readonly batches = new Map<string, Map<string, CertifiedJson>>();

  get(electionId: string, batchNo: number, pkgDigest: string): CertifiedJson | undefined {
    return this.batches.get(`${electionId}:${batchNo}`)?.get(pkgDigest);
  }

  /** `batch_certified` over `GET /batches/{n}/digests`, unless already done. */
  async certify(
    ctx: VoterContext,
    lease: Lease,
    opened: OpenedKeySet,
    batchNo: number,
    pkgDigest: string
  ): Promise<CertifiedJson> {
    const id = opened.info.electionId;
    const known = this.get(id, batchNo, pkgDigest);
    if (known) return known;
    const route = `${electionRoute(id)}/batches/${batchNo}/digests`;
    const batch = await ctx.transport.get(route, { signal: lease.signal });
    const certified = JSON.parse(
      await lease.call('batch_certified', [opened.keys, batch, pkgDigest, opened.trusted], {
        route,
      })
    ) as CertifiedJson;
    // The route's number is the hub's word; only the certified entry says which batch it is.
    if (certified.batchNo !== batchNo) {
      throw new VerificationError(
        'certificate',
        'the hub served another batch than its status names'
      );
    }
    const key = `${id}:${batchNo}`;
    const entries = this.batches.get(key) ?? new Map<string, CertifiedJson>();
    entries.set(pkgDigest, certified);
    this.batches.set(key, entries);
    return certified;
  }
}

/**
 * The fate from the protocol route, refined by the explorer route only for a logged package; with
 * `certify` the batch's certificate is checked (cached) and a failure throws.
 */
export const ballotStatus = async (
  ctx: VoterContext,
  cache: CertifyCache,
  electionId: string,
  pkgDigest: string,
  options: { certify: boolean; signal?: AbortSignal }
): Promise<BallotStatusInfo> => {
  const id = normalizeId(electionId, 'electionId');
  const digest = normalizeId(pkgDigest, 'pkgDigest');
  const route = `${electionRoute(id)}/packages/${digest}`;
  const bytes = await ctx.transport.get(route, { signal: options.signal });
  const fate = JSON.parse(await ctx.call('decode_package_status', [bytes])) as PackageStatusJson;
  const info: BallotStatusInfo = {
    electionId: id,
    pkgDigest: digest,
    status: fate.fate,
    batchNo: fate.batchNo,
    position: fate.position,
    rejectedBy: fate.rejectedBy,
    queue: fate.queued && {
      ahead: fate.queued.ahead,
      retryAfterMs: fate.queued.retryAfterMs,
      blocked: fate.queued.blocked,
    },
    refused: null,
    certified: false,
    trust: 'hub',
  };
  if (fate.refused) {
    const reason = fate.refused.error;
    if (!isAdmissionErrorCode(reason)) throw new HubDecodeError(route, 'an unknown refusal');
    const min = fate.refused.min;
    info.refused = { reason, min: min === undefined ? null : Number(min) };
  }
  if (fate.fate !== 'logged') return info;
  if (fate.batchNo === null) throw new HubDecodeError(route, 'a logged package without batch');
  const batchNo = fate.batchNo;

  if (options.certify) {
    const certified =
      cache.get(id, batchNo, digest) ??
      (await ctx.work().operation(
        async lease => {
          const opened = await openKeySet(ctx, lease, id, { thetaRule: false });
          return cache.certify(ctx, lease, opened, batchNo, digest);
        },
        { signal: options.signal }
      ));
    info.position = certified.position;
    info.certified = true;
  }

  try {
    const served = await ctx.api.elections.ballot(id, digest, { signal: options.signal });
    if (served.status === 'logged') {
      if (served.superseded) info.status = 'superseded';
      else if (served.excluded === true) info.status = 'excluded';
      else if (served.counted === true) info.status = 'counted';
    }
  } catch (err) {
    // The refinement is the hub's word anyway; without it the package stays `logged`.
    if (!(err instanceof ExplorerApiError)) throw err;
  }
  return info;
};

const ENDS: readonly BallotStatus[] = ['rejected', 'refused', 'superseded', 'excluded'];

const reached = (status: BallotStatus, target: 'logged' | 'counted') =>
  ENDS.includes(status) || status === 'counted' || (target === 'logged' && status === 'logged');

/** The shortest and the longest wait between two polls (SPEC.md "Ingest queue"). */
const POLL_MIN_MS = 250;
const POLL_MAX_MS = 10_000;

/** The least `retryAfterMs` a moving queue's wait is extended by four times. */
const MOVING_MIN_MS = 1_000;

/**
 * Polls {@link ballotStatus}, yielding each change, until the target, a final fate or the timeout
 * (`WaitTimeoutError`), which ends only a queue that does not move. The pacing and the moving-queue
 * extension are SPEC.md's (TypeScript SDK).
 */
export async function* watchStatus(
  ctx: VoterContext,
  cache: CertifyCache,
  electionId: string,
  pkgDigest: string,
  options: BallotWaitOptions & { certify: boolean }
): AsyncGenerator<BallotStatusInfo> {
  const target = options.target ?? 'logged';
  if (target !== 'logged' && target !== 'counted') {
    throw new InvalidInputError('target', "target must be 'logged' or 'counted'");
  }
  const timeoutMs = requireSafeUint(
    options.timeoutMs ?? (target === 'logged' ? 120_000 : 600_000),
    'timeoutMs'
  );
  const leastMs = requireSafeUint(options.pollIntervalMs ?? POLL_MIN_MS, 'pollIntervalMs', {
    min: 1,
  });
  let pollMs = leastMs;
  const now = ctx.nowMs ?? Date.now;
  const wait = ctx.sleep ?? realSleep;
  const started = now();
  let deadline = started + timeoutMs;
  let last: string | undefined;
  let lastAhead: number | undefined;
  for (;;) {
    const status = await ballotStatus(ctx, cache, electionId, pkgDigest, options);
    const seen = JSON.stringify([status.status, status.batchNo, status.position, status.certified]);
    if (seen !== last) {
      last = seen;
      yield status;
    }
    if (reached(status.status, target)) return;
    const t = now();
    const queue = status.status === 'queued' ? status.queue : null;
    if (queue && lastAhead !== undefined && queue.ahead < lastAhead) {
      const hint = Math.min(Math.max(queue.retryAfterMs, MOVING_MIN_MS), POLL_MAX_MS);
      deadline = Math.max(deadline, t + 4 * hint);
    }
    lastAhead = queue?.ahead;
    if (t >= deadline) throw new WaitTimeoutError(`the ballot to be ${target}`, t - started);
    // The hub's hint paces a queued ballot; without one the wait doubles.
    const hint = status.queue?.retryAfterMs ?? 0;
    let pause = Math.min(Math.max(hint, leastMs), POLL_MAX_MS);
    if (hint === 0) {
      pause = pollMs;
      pollMs = Math.max(pollMs, Math.min(pollMs * 2, POLL_MAX_MS));
    }
    await wait(Math.min(pause, deadline - t), options.signal);
  }
}
