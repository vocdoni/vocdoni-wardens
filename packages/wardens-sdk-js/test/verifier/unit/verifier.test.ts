import { createHash } from 'node:crypto';
import {
  PROOF_BYTES_PER_BALLOT,
  ReceiptError,
  TrustAnchorError,
  VerificationLimitError,
  WardensSDK,
  planVerification,
  type Progress,
} from '../../../src';
import { parseReport } from '../../../src/verifier/report';
import { fakeFetch, ID_A, ID_B, info, pagination, summary } from '../../helpers/fakeHub';
import { mockVerifierRuntime, type MockVerifierCall } from '../../helpers/mockVerifier';

const HUB = 'http://hub.test:8700';
const LIST = `${'11'.repeat(32)} warden-1\n${'22'.repeat(32)} warden-2\n`;
const BIG = '76861433640456465';

const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

/** What the crate returns for `call`, in its exact shape (js.rs `Report`). */
const rawReport = (call: MockVerifierCall, over: Record<string, unknown> = {}) => ({
  verdict: 'verified',
  hubUrl: call.hubUrl,
  electionId: call.electionId,
  paramsDigest: 'aa'.repeat(32),
  manifestHead: 'bb'.repeat(32),
  state: 'finished',
  tally: [BIG, '3'],
  consistency: 'consistent',
  excludedCount: 0,
  partials: 3,
  countedCount: 2,
  checkKind:
    call.kind === 'checkReceipt' ? 'light' : call.checkBallotProofs ? 'fullWithProofs' : 'full',
  ballotProofsChecked: call.checkBallotProofs,
  bodiesBoundByFreeze: true,
  warnings:
    call.checkBallotProofs || call.kind === 'checkReceipt' ? [] : ['ballot proofs not checked'],
  receipt: call.pkgDigest
    ? {
        pkgDigest: call.pkgDigest,
        logged: true,
        batchNo: 0,
        position: 1,
        voterId: 'dd'.repeat(32),
        finalForVoter: true,
        excluded: false,
        counted: true,
        pinned: call.kind === 'checkReceipt' || call.expectedParamsHex !== undefined,
        countedIndex: null,
        countedTotal: null,
      }
    : null,
  trustSource: call.trustSource,
  trustListSha256: call.trustSource === 'hub' ? null : sha256(call.trustedListText),
  bytesReceived: 4096,
  error: null,
  errorCode: null,
  ...over,
});

const hub = (ballotCount = 3, summaryStatus = 200) =>
  fakeFetch(url =>
    url.pathname.endsWith('/info')
      ? { body: info() }
      : summaryStatus !== 200
        ? { status: summaryStatus, body: { code: 5000, message: 'internal error' } }
        : url.pathname.endsWith('/ballots')
          ? {
              body: {
                ballots: [{ sizeBytes: 1000 }, { sizeBytes: 3000 }],
                pagination: pagination(2),
              },
            }
          : { body: summary({ ballotCount, params: { maxValue: '1' } }) }
  );

const sdkWith = async (
  respond: (call: MockVerifierCall) => unknown,
  { ballotCount = 3, list = LIST as string | null, summaryStatus = 200, browser = false } = {}
) => {
  const calls: MockVerifierCall[] = [];
  const runtime = mockVerifierRuntime(
    call => {
      calls.push(call);
      return { report: respond(call), batches: 3 };
    },
    { browser }
  );
  const sdk = new WardensSDK({
    hubUrl: HUB,
    fetch: hub(ballotCount, summaryStatus).fetchImpl,
    trustedWardens: list ?? undefined,
    runtime,
  });
  await sdk.init();
  return { sdk, calls };
};

describe('verifier wrapper', () => {
  it('runs a whole-election check and returns the typed report with progress', async () => {
    const { sdk, calls } = await sdkWith(call => JSON.stringify(rawReport(call)));
    const progress: Progress[] = [];
    const report = await sdk.verifyElection(`0x${ID_A.toUpperCase()}`, {
      checkBallotProofs: true,
      receipt: ID_B,
      onProgress: p => progress.push(p),
    });
    expect(calls).toEqual([
      {
        kind: 'verifyElection',
        hubUrl: HUB,
        electionId: ID_A,
        trustedListText: LIST,
        trustSource: 'user',
        checkBallotProofs: true,
        pkgDigest: ID_B,
      },
    ]);
    expect(report).toMatchObject({
      verdict: 'verified',
      state: 'finished',
      tally: [BIG, '3'],
      checkKind: 'fullWithProofs',
      ballotProofsChecked: true,
      trustSource: 'user',
      receipt: { pkgDigest: ID_B, counted: true, finalForVoter: true, pinned: false },
      partials: 3,
      warnings: [],
    });
    expect(progress.map(p => p.batchesDone)).toEqual([1, 2, 3]);
    expect(progress[0]).toEqual({
      phase: 'batches',
      batchesDone: 1,
      batchesTotal: 3,
      proofsChecked: 0,
    });
  });

  it('passes each verdict through unchanged', async () => {
    for (const verdict of [
      'verified',
      'refuted',
      'incomplete',
      'notClosed',
      'cancelled',
    ] as const) {
      const { sdk } = await sdkWith(call =>
        rawReport(call, { verdict, error: verdict === 'refuted' ? 'bad sum' : null })
      );
      await expect(sdk.verifyElection(ID_A)).resolves.toMatchObject({ verdict });
    }
  });

  it('runs the light check with the receipt params, never fetched ones', async () => {
    const { sdk, calls } = await sdkWith(call => rawReport(call));
    // The receipt file is as strict as the CLI's: upper case, `0x` or another key is refused.
    for (const bad of [
      { electionId: ID_A, pkgDigest: ID_B, paramsHex: 'C0FFEE' },
      { electionId: `0x${ID_A}`, pkgDigest: ID_B, paramsHex: 'c0ffee' },
      { electionId: ID_A, pkgDigest: ID_B, paramsHex: 'c0ffee', note: 1 },
    ]) {
      await expect(sdk.checkReceipt(JSON.stringify(bad))).rejects.toBeInstanceOf(ReceiptError);
    }
    expect(calls).toEqual([]);
    const report = await sdk.checkReceipt(
      JSON.stringify({ electionId: ID_A, pkgDigest: ID_B, paramsHex: 'c0ffee' })
    );
    expect(calls[0]).toMatchObject({
      kind: 'checkReceipt',
      electionId: ID_A,
      pkgDigest: ID_B,
      expectedParamsHex: 'c0ffee',
      trustedListText: LIST,
    });
    expect(report).toMatchObject({ verdict: 'verified', checkKind: 'light' });
  });

  it('has no fallback: no trust anchor or no usable wasm is an error, not a run', async () => {
    const { sdk, calls } = await sdkWith(call => rawReport(call), { list: null });
    await expect(sdk.verifyElection(ID_A)).rejects.toBeInstanceOf(TrustAnchorError);
    await expect(
      sdk.checkReceipt({ electionId: ID_A, pkgDigest: ID_B, paramsHex: 'aa' })
    ).rejects.toBeInstanceOf(TrustAnchorError);
    await expect(sdkWith(call => rawReport(call), { list: 'not a list' })).rejects.toMatchObject({
      name: 'TrustAnchorError',
      reason: 'malformed',
    });
    expect(calls).toEqual([]);

    // Without a verifier the check runs on the runtime: a module it cannot trust is an error.
    const bare = new WardensSDK({
      hubUrl: HUB,
      fetch: hub().fetchImpl,
      trustedWardens: LIST,
      runtime: { wasm: new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]) },
    });
    await bare.init();
    await expect(bare.verifyElection(ID_A)).rejects.toMatchObject({
      name: 'WasmError',
      reason: 'integrity',
    });
    await bare.destroy();
  });

  it('labels a check against the hub list as trustSource hub, with no list text', async () => {
    const { sdk, calls } = await sdkWith(call => rawReport(call, { trustListSha256: null }), {
      list: null,
    });
    const report = await sdk.verifyElection(ID_A, { selfConsistency: true });
    expect(calls[0]).toMatchObject({ trustSource: 'hub', trustedListText: '' });
    expect(report).toMatchObject({
      verdict: 'verified',
      trustSource: 'hub',
      trustListSha256: null,
    });
  });

  it('refuses elections over the size limit in a browser and points to the CLI', async () => {
    const plain = await sdkWith(call => rawReport(call), { ballotCount: 100_001, browser: true });
    const err = await plain.sdk.verifyElection(ID_A).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(VerificationLimitError);
    expect((err as VerificationLimitError).plan).toMatchObject({
      allowed: false,
      maxBallots: 100_000,
      cliCommand: `wardens-cli verify election --hub ${HUB} --trusted trusted.txt --election ${ID_A}`,
    });
    expect(plain.calls).toEqual([]);

    const proofs = await sdkWith(call => rawReport(call), { ballotCount: 2_001, browser: true });
    await expect(
      proofs.sdk.verifyElection(ID_A, { checkBallotProofs: true })
    ).rejects.toBeInstanceOf(VerificationLimitError);
    await expect(proofs.sdk.verifyElection(ID_A)).resolves.toMatchObject({ verdict: 'verified' });
    await expect(
      planVerification(proofs.sdk.api, HUB, ID_A, { checkBallotProofs: true })
    ).resolves.toMatchObject({
      allowed: false,
      ballotCount: 2_001,
      estimatedBytes: 2_001 * (2000 + PROOF_BYTES_PER_BALLOT),
    });
    // The served sizes leave the proofs out; a check without them downloads none.
    await expect(planVerification(proofs.sdk.api, HUB, ID_A)).resolves.toMatchObject({
      estimatedBytes: 2000 * 2_001,
    });
  });

  it('runs elections over the browser limit natively', async () => {
    for (const [ballotCount, checkBallotProofs] of [
      [100_001, false],
      [2_001, true],
    ] as const) {
      const { sdk, calls } = await sdkWith(call => rawReport(call), { ballotCount });
      await expect(sdk.verifyElection(ID_A, { checkBallotProofs })).resolves.toMatchObject({
        verdict: 'verified',
      });
      expect(calls).toHaveLength(1);
    }
  });

  it('reports incomplete, never throws, when the hub does not give the election size', async () => {
    for (const list of [LIST, null]) {
      const { sdk, calls } = await sdkWith(call => rawReport(call), { list, summaryStatus: 500 });
      const report = await sdk.verifyElection(ID_A, { selfConsistency: list === null });
      expect(report).toMatchObject({
        verdict: 'incomplete',
        electionId: ID_A,
        tally: null,
        trustSource: list === null ? 'hub' : 'user',
        trustListSha256: list === null ? null : sha256(LIST),
      });
      expect(report.error).toMatch(
        /^the hub did not give the election's size, so the check did not run: .*HTTP 500/
      );
      expect(calls).toEqual([]);
    }
  });

  it('turns a trap, a failing module and a malformed report into incomplete', async () => {
    const trap = await sdkWith(() => {
      throw new WebAssembly.RuntimeError('unreachable executed');
    });
    await expect(trap.sdk.verifyElection(ID_A)).resolves.toMatchObject({
      verdict: 'incomplete',
      error: 'the verifier trapped',
      tally: null,
      trustSource: 'user',
    });
    const fault = await sdkWith(() => {
      throw new Error('the hub closed the stream');
    });
    await expect(fault.sdk.verifyElection(ID_A)).resolves.toMatchObject({
      verdict: 'incomplete',
      error: 'the verifier stopped: the hub closed the stream',
      tally: null,
      trustSource: 'user',
    });

    const cases: [string, unknown][] = [
      ['not an object', 'verified'],
      ['verdict', { verdict: 'ok' }],
      ['not an object', null],
      ['tally', (call: MockVerifierCall) => rawReport(call, { tally: [Number(BIG)] })],
      ['tally', (call: MockVerifierCall) => rawReport(call, { tally: ['01'] })],
      // U0's guesses: partial sums as an array, a receipt's `final`.
      [
        'partials',
        (call: MockVerifierCall) => rawReport(call, { partials: [{ index: 1, sums: ['1'] }] }),
      ],
      [
        'receipt.finalForVoter',
        (call: MockVerifierCall) => {
          const { finalForVoter, ...receipt } =
            rawReport({ ...call, pkgDigest: ID_B }).receipt ?? {};
          return rawReport(call, { receipt: { ...receipt, final: finalForVoter } });
        },
      ],
      [
        'consistency',
        (call: MockVerifierCall) => rawReport(call, { consistency: 'no_cross_check' }),
      ],
      ['state', (call: MockVerifierCall) => rawReport(call, { state: 'failed_tally_timeout' })],
      ['warnings', (call: MockVerifierCall) => rawReport(call, { warnings: undefined })],
      ['warnings', (call: MockVerifierCall) => rawReport(call, { warnings: [1] })],
      [
        'trustListSha256 differs from the request',
        (call: MockVerifierCall) => rawReport(call, { trustListSha256: sha256('another list') }),
      ],
      [
        'checkKind differs from the request',
        (call: MockVerifierCall) => rawReport(call, { checkKind: 'light' }),
      ],
      [
        'receipt differs from the request',
        (call: MockVerifierCall) => rawReport({ ...call, pkgDigest: ID_A }),
      ],
    ];
    for (const [what, raw] of cases) {
      const { sdk } = await sdkWith(call => (typeof raw === 'function' ? raw(call) : raw));
      const report = await sdk.verifyElection(ID_A);
      expect([what, report.verdict]).toEqual([what, 'incomplete']);
      expect(report.error).toBe(`the verifier returned a malformed report (${what})`);
      expect(report.tally).toBeNull();
    }
  });

  it('does not accept a report for another election or trust source', () => {
    const context = {
      hubUrl: HUB,
      electionId: ID_A,
      checkKind: 'full' as const,
      trustSource: 'hub' as const,
      trustListSha256: null,
      receipt: null,
    };
    const call: MockVerifierCall = {
      kind: 'verifyElection',
      hubUrl: HUB,
      electionId: ID_A,
      trustedListText: '',
      trustSource: 'hub',
      checkBallotProofs: false,
    };
    const base = rawReport(call);
    expect(parseReport({ ...base, trustSource: 'user' }, context).verdict).toBe('incomplete');
    expect(parseReport({ ...base, electionId: ID_B }, context).verdict).toBe('incomplete');
    expect(parseReport({ ...base, trustListSha256: sha256('') }, context).verdict).toBe(
      'incomplete'
    );
    expect(parseReport(base, context).verdict).toBe('verified');
    // A run that asked for proofs and did not check them is never verified.
    expect(parseReport(base, { ...context, checkKind: 'fullWithProofs' }).verdict).toBe(
      'incomplete'
    );
    const unchecked = {
      ...base,
      verdict: 'incomplete',
      error: 'ballot proofs not checked: no policy',
    };
    expect(parseReport(unchecked, { ...context, checkKind: 'fullWithProofs' })).toMatchObject({
      verdict: 'incomplete',
      error: 'ballot proofs not checked: no policy',
    });
  });

  it('resolves cancelled when the signal aborts', async () => {
    const runtime = mockVerifierRuntime(call => ({ report: rawReport(call), batches: 50 }), {
      stepMs: 20,
    });
    const sdk = new WardensSDK({
      hubUrl: HUB,
      fetch: hub().fetchImpl,
      trustedWardens: LIST,
      runtime,
    });
    await sdk.init();
    const controller = new AbortController();
    const run = sdk.verifyElection(ID_A, {
      signal: controller.signal,
      onProgress: () => controller.abort(),
    });
    await expect(run).resolves.toMatchObject({ verdict: 'cancelled', tally: null, error: null });
  });
});
