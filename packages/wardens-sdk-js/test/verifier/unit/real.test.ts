import { randomBytes } from 'node:crypto';
import {
  BALLOT_PROOFS_NOT_CHECKED,
  InvalidInputError,
  RECEIPT_PARAMS_MISMATCH,
  VerificationError,
  WardensSDK,
  isReceiptParamsMismatch,
  type Progress,
  type Receipt,
} from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { bytesToHex } from '../../../src/utils/hex';
import { COUNTED_AT, SUPERSEDED_AT, httpHub, verifiedHandler } from '../../helpers/httpHub';
import { realRuntime } from '../../helpers/organizerHub';
import { u64le } from '../../helpers/signRequests';
import { REAL } from '../../helpers/runtimeEnv';
import { VERIFIED, electionPath, flip } from '../../helpers/verifiedFixture';

const ID = VERIFIED.electionId;
const receiptOf = (pkgDigest: string, paramsHex = VERIFIED.paramsHex): Receipt => ({
  electionId: ID,
  pkgDigest,
  paramsHex,
});

/** The recorded params with `end` one second later: canonical, of the same election id. */
const laterParams = () => {
  const hex = (n: number) => bytesToHex(u64le(BigInt(n)));
  const window = hex(VERIFIED.start) + hex(VERIFIED.end);
  expect(VERIFIED.paramsHex.split(window)).toHaveLength(2);
  return VERIFIED.paramsHex.replace(window, hex(VERIFIED.start) + hex(VERIFIED.end + 1));
};

describe.skipIf(!REAL)('verification on the real WASM over a recorded verified election', () => {
  let runtime: Runtime;
  let hub: Awaited<ReturnType<typeof httpHub>>;
  let sdk: WardensSDK;

  beforeAll(async () => {
    runtime = realRuntime();
    hub = await httpHub(verifiedHandler);
    sdk = new WardensSDK({ hubUrl: hub.url, trustedWardens: VERIFIED.trusted, runtime });
    await sdk.init();
  });

  afterAll(async () => {
    await sdk?.destroy();
    await hub?.close();
    await runtime?.destroy();
  });

  it('verifies the election and tells each receipt fate apart (AC11)', async () => {
    const progress: Progress[] = [];
    const counted = await sdk.verifyElection(ID, {
      receipt: receiptOf(VERIFIED.counted),
      onProgress: p => progress.push(p),
    });
    expect(counted).toMatchObject({
      verdict: 'verified',
      hubUrl: hub.url,
      state: 'finished',
      tally: VERIFIED.tally,
      checkKind: 'full',
      trustSource: 'user',
      trustListSha256: sdk.trust?.sha256,
      // Proof checking is optional in the browser, and a report without it says so.
      ballotProofsChecked: false,
      bodiesBoundByFreeze: true,
      warnings: [BALLOT_PROOFS_NOT_CHECKED],
      receipt: {
        pkgDigest: VERIFIED.counted,
        logged: true,
        ...COUNTED_AT,
        finalForVoter: true,
        excluded: false,
        counted: true,
        pinned: true,
      },
      error: null,
    });
    expect(sdk.trust?.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(progress.length).toBeGreaterThan(0);
    expect(progress.every(p => ['batches', 'revisit', 'proofs'].includes(p.phase))).toBe(true);

    const superseded = await sdk.verifyElection(ID, { receipt: VERIFIED.superseded });
    expect(superseded).toMatchObject({
      verdict: 'verified',
      receipt: {
        logged: true,
        ...SUPERSEDED_AT,
        finalForVoter: false,
        counted: false,
        pinned: false,
      },
    });
    const stranger = bytesToHex(randomBytes(32));
    const neverLogged = await sdk.verifyElection(ID, { receipt: stranger });
    expect(neverLogged).toMatchObject({
      verdict: 'verified',
      receipt: { pkgDigest: stranger, logged: false, counted: false },
    });
  });

  it('answers the light check of a superseded receipt with a proven absence only', async () => {
    const counted = await sdk.checkReceipt(receiptOf(VERIFIED.counted));
    expect(counted).toMatchObject({
      verdict: 'verified',
      checkKind: 'light',
      warnings: [],
      tally: VERIFIED.tally,
      receipt: { counted: true, pinned: true },
    });
    expect(counted.receipt?.countedTotal).toBeGreaterThan(counted.receipt?.countedIndex ?? -1);

    const light = await sdk.checkReceipt(receiptOf(VERIFIED.superseded));
    expect(light).toMatchObject({
      verdict: 'verified',
      checkKind: 'light',
      state: 'finished',
      // The light check cannot say why: every fate but `counted` stays unknown.
      receipt: { counted: false, logged: null, finalForVoter: null, excluded: null },
    });
    // No absence proof served (a 404) is no verdict, never "not counted".
    const unknown = await sdk.checkReceipt(receiptOf(bytesToHex(randomBytes(32))));
    expect(unknown).toMatchObject({ verdict: 'incomplete', checkKind: 'light' });
  });

  // Receipts are unsigned: one that differs proves nothing against the hub (ruling R36).
  it('reports a receipt of other params as not matching the election, never refuted', async () => {
    const other = receiptOf(VERIFIED.counted, laterParams());
    const before = hub.requests.length;
    const full = await sdk.verifyElection(ID, { receipt: other });
    expect(full).toMatchObject({
      verdict: 'incomplete',
      errorCode: RECEIPT_PARAMS_MISMATCH,
      tally: null,
      receipt: { pinned: true },
    });
    expect(isReceiptParamsMismatch(full)).toBe(true);
    expect(full.error).toMatch(/params/);
    // The size read, the election and nothing after it.
    expect(hub.requests.slice(before).map(r => r.path)).toEqual([
      `/explorer/v1/elections/${ID}`,
      `/v1/elections/${ID}`,
    ]);
    const light = await sdk.checkReceipt(other);
    expect(light).toMatchObject({ verdict: 'incomplete', errorCode: RECEIPT_PARAMS_MISMATCH });
    expect(isReceiptParamsMismatch(light)).toBe(true);
  });

  it("checks against the hub's own list only as a self-consistency check", async () => {
    const bare = new WardensSDK({ hubUrl: hub.url, runtime });
    await bare.init();
    const before = hub.requests.length;
    const report = await bare.verifyElection(ID, { selfConsistency: true });
    expect(report).toMatchObject({
      verdict: 'verified',
      trustSource: 'hub',
      trustListSha256: null,
      tally: VERIFIED.tally,
    });
    expect(hub.requests.slice(before).map(r => r.path)).toContain('/v1/wardens');
    // waitForResult never calls that verified.
    const result = await bare.waitForResult(ID, { verify: { selfConsistency: true } });
    expect(result).toMatchObject({
      trust: 'hub',
      report: { verdict: 'verified', trustSource: 'hub' },
    });
    await bare.destroy();
  });

  it('compares the verified tally with the published one lane for lane (R28)', async () => {
    const published = await sdk.waitForResult(ID);
    expect(published).toMatchObject({ trust: 'hub', report: null });
    const result = await sdk.waitForResult(ID, { verify: true });
    expect(result.trust).toBe('verified');
    // Both are the packed lanes of the verified election; the fields are decoded apart.
    expect(result.report?.tally).toEqual(result.tally?.map(String));
    expect(result.tally?.map(String)).toEqual(VERIFIED.tally);
    expect(result.fieldTally?.length).toBeGreaterThan(result.tally?.length ?? 0);
  });

  it('decodes the lane tally into the ballot fields of the policy (R38)', async () => {
    const report = await sdk.verifyElection(ID);
    const policy = await sdk.verifier.describePolicy(ID);
    expect(policy).toMatchObject({ electionId: ID, paramsDigest: report.paramsDigest });
    expect(policy?.packing.lanes).toBe(VERIFIED.tally.length);
    expect(typeof policy?.mode.maxValue).toBe('bigint');

    // The same sums as the decode bound to the authenticated key set.
    const result = await sdk.waitForResult(ID);
    const fields = result.fieldTally?.map(String);
    expect(fields).toHaveLength(policy?.mode.numFields ?? 0);
    const reported = await sdk.verifier.decodeTally(ID, VERIFIED.tally);
    expect(reported).toEqual({ fields, policy, authenticated: false });
    const bound = await sdk.verifier.decodeTally(ID, report.tally ?? [], {
      paramsDigest: report.paramsDigest ?? '',
    });
    expect(bound).toEqual({ fields, policy, authenticated: true });

    // A policy of other params than the trusted ones decodes nothing.
    await expect(
      sdk.verifier.decodeTally(ID, VERIFIED.tally, { paramsDigest: '00'.repeat(32) })
    ).rejects.toMatchObject({ reason: 'policy_mismatch' });
    // Lanes of another shape are refused in WASM, never cut.
    await expect(sdk.verifier.decodeTally(ID, [...VERIFIED.tally, '1'])).rejects.toBeInstanceOf(
      InvalidInputError
    );
    // An election without a policy has none to decode with.
    const other = 'ab'.repeat(32);
    await expect(sdk.verifier.describePolicy(other)).resolves.toBeNull();
    await expect(sdk.verifier.decodeTally(other, ['1'])).resolves.toBeNull();
  });

  it('refuses a policy that does not decode strictly', async () => {
    const path = `${electionPath}/policy`;
    const tampered = await httpHub(req => {
      const answer = verifiedHandler(req);
      const body = answer?.body;
      return req.path === path && body instanceof Uint8Array
        ? { body: flip(body, body.length - 1) }
        : answer;
    });
    const lying = new WardensSDK({ hubUrl: tampered.url, runtime });
    await lying.init();
    await expect(lying.verifier.describePolicy(ID)).rejects.toBeInstanceOf(VerificationError);
    await expect(lying.verifier.decodeTally(ID, VERIFIED.tally)).rejects.toBeInstanceOf(
      VerificationError
    );
    await lying.destroy();
    await tampered.close();
  });

  it('returns a cancelled report when the run is aborted', async () => {
    const controller = new AbortController();
    const report = await sdk.verifyElection(ID, {
      signal: controller.signal,
      onProgress: () => controller.abort(),
    });
    expect(report).toMatchObject({ verdict: 'cancelled', tally: null, receipt: null });
    // The next run starts a new verify instance.
    await expect(sdk.verifyElection(ID)).resolves.toMatchObject({ verdict: 'verified' });
  });
});
