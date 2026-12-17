import { ExplorerApiError, HubDecodeError, InvalidInputError, WaitTimeoutError } from '../errors';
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

  /** `batch_certified` over `GET /batches/{n}/packages`, unless already done. */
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
    const route = `${electionRoute(id)}/batches/${batchNo}/packages`;
    const batch = await ctx.transport.get(route, { signal: lease.signal });
    const certified = JSON.parse(
      await lease.call('batch_certified', [opened.keys, batch, pkgDigest, opened.trusted], {
        route,
      })
    ) as CertifiedJson;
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
    certified: false,
    trust: 'hub',
  };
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

const ENDS: readonly BallotStatus[] = ['rejected', 'superseded', 'excluded'];

const reached = (status: BallotStatus, target: 'logged' | 'counted') =>
  ENDS.includes(status) || status === 'counted' || (target === 'logged' && status === 'logged');

/**
 * Polls {@link ballotStatus}, yielding each change, until the target, a final fate
 * (`rejected`, `superseded`, `excluded`) or the timeout (`WaitTimeoutError`).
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
  const pollMs = requireSafeUint(options.pollIntervalMs ?? 2_000, 'pollIntervalMs', { min: 1 });
  const now = ctx.nowMs ?? Date.now;
  const wait = ctx.sleep ?? realSleep;
  const started = now();
  let last: string | undefined;
  for (;;) {
    const status = await ballotStatus(ctx, cache, electionId, pkgDigest, options);
    const seen = JSON.stringify([status.status, status.batchNo, status.position, status.certified]);
    if (seen !== last) {
      last = seen;
      yield status;
    }
    if (reached(status.status, target)) return;
    const waited = now() - started;
    if (waited >= timeoutMs) throw new WaitTimeoutError(`the ballot to be ${target}`, waited);
    await wait(Math.min(pollMs, timeoutMs - waited), options.signal);
  }
}
