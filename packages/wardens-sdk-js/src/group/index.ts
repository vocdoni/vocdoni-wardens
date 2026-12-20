import { InvalidInputError } from '../errors';
import { runtimeOption } from '../keys/signRequest';
import type { WardensRuntime } from '../runtime/types';
import type { Hex } from '../types';
import { normalizeId } from '../utils/hex';

/** How a group's voters are split: by `shard_of` of their voter id, or by the organizer. */
export type GroupRule = 'hash' | 'district';

export interface GroupShard {
  index: number;
  electionId: Hex;
  censusRoot: Hex;
  size: number;
  paramsDigest: Hex;
  /** Mirrors or front ends of the one hub that keeps the shard's log, tried in order. */
  urls: string[];
}

export type RerunCause = 'failed' | 'no_manifest' | 'closed_early' | 'unavailable';

/** A signed rerun of shard `index`: election `electionId` replaces `prevElectionId`. */
export interface GroupAmendment {
  index: number;
  attempt: number;
  prevElectionId: Hex;
  prevState: number;
  cause: RerunCause;
  electionId: Hex;
  paramsDigest: Hex;
  urls: string[];
}

/** The election a shard runs as now: the original (attempt 0) or its last rerun. */
export interface GroupAttempt {
  index: number;
  electionId: Hex;
  urls: string[];
  attempt: number;
}

/**
 * A group with its pinned manifest, signature checked in WASM, and the amendments of it a hub
 * serves (SPEC.md "Election groups").
 */
export interface Group {
  groupId: Hex;
  manifestDigest: Hex;
  organizerPk: Hex;
  groupNonce: Hex;
  /** Unix seconds. */
  start: number;
  end: number;
  rule: GroupRule;
  rollSize: bigint;
  shards: GroupShard[];
  amendments: GroupAmendment[];
  /** Per shard, its election now; `null` where its amendments fork (do not vote there). */
  current: (GroupAttempt | null)[];
}

interface GroupOptions {
  runtime?: WardensRuntime;
  /** Accept `http` hub URLs on loopback hosts: development only. */
  loopbackHttp?: boolean;
}

interface FetchGroupOptions extends GroupOptions {
  fetch?: typeof fetch;
  signal?: AbortSignal;
}

type GroupJson = Omit<Group, 'rollSize'> & { rollSize: string };

/**
 * The group `groupId` from `objects`, a hub's `GET /v1/groups/{groupId}` body: only the
 * manifest whose digest is `manifestDigest` counts. Throws `VerificationError` when it is not
 * served or does not verify.
 */
export const openGroup = async (
  objects: Uint8Array,
  groupId: Hex,
  manifestDigest: Hex,
  options?: GroupOptions
): Promise<Group> => {
  const out = JSON.parse(
    await runtimeOption(options).call('group_open', [
      objects,
      normalizeId(groupId, 'groupId'),
      normalizeId(manifestDigest, 'manifestDigest'),
      options?.loopbackHttp ?? false,
    ])
  ) as GroupJson;
  return { ...out, rollSize: BigInt(out.rollSize) };
};

/**
 * `fetchGroup`: the group as `hubUrl` serves it, which is only a hint: the pinned digest and the
 * organizer's signature decide, never the hub.
 */
export const fetchGroup = async (
  hubUrl: string,
  groupId: Hex,
  manifestDigest: Hex,
  options?: FetchGroupOptions
): Promise<Group> => {
  const get = options?.fetch ?? globalThis.fetch;
  const url = `${hubUrl.replace(/\/+$/, '')}/v1/groups/${normalizeId(groupId, 'groupId')}`;
  const res = await get(url, { signal: options?.signal });
  if (!res.ok) throw new InvalidInputError('hub', `GET ${url}: HTTP ${res.status}`);
  return openGroup(new Uint8Array(await res.arrayBuffer()), groupId, manifestDigest, options);
};

/** The shard of `voterId` under the hash rule; `null` under the district rule (the link names it). */
export const shardFor = async (
  group: Group,
  voterId: Hex,
  options?: GroupOptions
): Promise<number | null> => {
  if (group.rule !== 'hash') return null;
  return runtimeOption(options).call('group_shard_of', [
    group.organizerPk,
    group.groupNonce,
    normalizeId(voterId, 'voterId'),
    group.shards.length,
  ]);
};

/** The election shard `index` runs as now, following its amendments; `null` on a fork. */
export const clientFor = (group: Group, index: number): GroupAttempt | null =>
  group.current[index] ?? null;

/** A group read once, with the routing a voting app needs. */
export class GroupClient {
  private constructor(
    readonly group: Group,
    private readonly options?: GroupOptions
  ) {}

  static async fetch(
    hubUrl: string,
    groupId: Hex,
    manifestDigest: Hex,
    options?: FetchGroupOptions
  ): Promise<GroupClient> {
    return new GroupClient(await fetchGroup(hubUrl, groupId, manifestDigest, options), options);
  }

  shardFor(voterId: Hex): Promise<number | null> {
    return shardFor(this.group, voterId, this.options);
  }

  clientFor(index: number): GroupAttempt | null {
    return clientFor(this.group, index);
  }
}

/** `verifyGroup`'s report; `outcome` is the Rust `GroupOutcome` as JSON. */
export interface GroupReport {
  verdict: 'complete' | 'incomplete' | 'error';
  error: string | null;
  trustedListSha256: string | null;
  /** What the verdict does not cover, e.g. "ballot proofs not checked" without `checkBallotProofs`. */
  warnings: string[];
  outcome: unknown;
}

export interface VerifyGroupOptions extends GroupOptions {
  /** Check every ballot proof of every shard; default false, and the report then warns. */
  checkBallotProofs?: boolean;
  /** Shards checked at once (default 4). */
  parallel?: number;
  /** A watcher's report (`wardens-cli watch group`). */
  observations?: unknown[];
  /** Contact only these hubs (a browser app's configured hubs); default: any the manifest lists. */
  allowedHubs?: string[];
  signal?: AbortSignal;
}

/**
 * `verify_group` in WASM: every shard of the group checked against `trustedListText`, and the
 * covered shards' per-field sums added (each shard's lanes decoded with its own policy). An
 * `incomplete` outcome's totals are a partial sum: never show them as the result.
 */
export const verifyGroup = async (
  hubUrl: string,
  groupId: Hex,
  manifestDigest: Hex,
  trustedListText: string,
  options?: VerifyGroupOptions
): Promise<GroupReport> =>
  (await runtimeOption(options).verify(
    'verify_group',
    [
      hubUrl,
      normalizeId(groupId, 'groupId'),
      normalizeId(manifestDigest, 'manifestDigest'),
      trustedListText,
      options?.checkBallotProofs ?? false,
      options?.parallel ?? 4,
      options?.observations ? JSON.stringify(options.observations) : null,
      options?.loopbackHttp ?? false,
      options?.allowedHubs ? JSON.stringify(options.allowedHubs) : null,
    ],
    { signal: options?.signal }
  )) as GroupReport;
