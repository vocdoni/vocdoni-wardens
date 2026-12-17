import { createHash } from 'node:crypto';
import {
  TrustListError,
  VerificationLimitError,
  WardensSDK,
  createMockVerifierModule,
  createVerifierWorker,
  createWasmVerifier,
  parseReport,
  type MockVerifierCall,
  type Progress,
  type Report,
} from '../../../src';
import { fakeFetch, ID_A, ID_B, info, pagination, summary } from '../../helpers/fakeHub';
import { loopbackWorker } from '../../helpers/loopbackWorker';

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
  verifiedElection: true,
  manifestHead: 'bb'.repeat(32),
  state: 'finished',
  tally: [BIG, '3'],
  consistency: 'consistent',
  excludedCount: 0,
  partials: 3,
  checkKind:
    call.kind === 'checkReceipt' ? 'light' : call.checkBallotProofs ? 'fullWithProofs' : 'full',
  ballotProofsChecked: call.checkBallotProofs,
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
  ...over,
});

const hub = (ballotCount = 3) =>
  fakeFetch(url =>
    url.pathname.endsWith('/info')
      ? { body: info() }
      : url.pathname.endsWith('/ballots')
        ? {
            body: {
              ballots: [{ sizeBytes: 1000 }, { sizeBytes: 3000 }],
              pagination: pagination(2),
            },
          }
        : { body: summary({ ballotCount, params: { maxValue: '1' } }) }
  );

const sdkWith = async (respond: (call: MockVerifierCall) => unknown, ballotCount = 3) => {
  const calls: MockVerifierCall[] = [];
  const mod = createMockVerifierModule(call => {
    calls.push(call);
    return { report: respond(call), batches: 3 };
  });
  const sdk = new WardensSDK({
    hubUrl: HUB,
    fetch: hub(ballotCount).fetchImpl,
    trustedWardens: LIST,
    verifier: createWasmVerifier(() => Promise.resolve(mod)),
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
      verifiedElection: true,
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
    const report = await sdk.checkReceipt(
      JSON.stringify({ electionId: ID_A, pkgDigest: ID_B, paramsHex: 'C0FFEE' })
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
    const { sdk, calls } = await sdkWith(call => rawReport(call));
    sdk.clearTrustedWardens();
    await expect(sdk.verifyElection(ID_A)).rejects.toBeInstanceOf(TrustListError);
    expect(() => sdk.setTrustedWardens('not a list')).toThrow(TrustListError);
    await expect(sdk.verifyElection(ID_A)).rejects.toBeInstanceOf(TrustListError);
    await expect(
      sdk.checkReceipt({ electionId: ID_A, pkgDigest: ID_B, paramsHex: 'aa' })
    ).rejects.toBeInstanceOf(TrustListError);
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
    const { sdk, calls } = await sdkWith(call => rawReport(call, { trustListSha256: null }));
    sdk.clearTrustedWardens();
    const report = await sdk.verifyElection(ID_A, { selfConsistency: true });
    expect(calls[0]).toMatchObject({ trustSource: 'hub', trustedListText: '' });
    expect(report).toMatchObject({
      verdict: 'verified',
      trustSource: 'hub',
      trustListSha256: null,
    });
  });

  it('refuses elections over the size limit and points to the CLI', async () => {
    const plain = await sdkWith(call => rawReport(call), 100_001);
    const err = await plain.sdk.verifyElection(ID_A).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(VerificationLimitError);
    expect((err as VerificationLimitError).plan).toMatchObject({
      allowed: false,
      maxBallots: 100_000,
      cliCommand: `wardens-cli verify election --hub ${HUB} --trusted trusted.txt --election ${ID_A}`,
    });
    expect(plain.calls).toEqual([]);

    const proofs = await sdkWith(call => rawReport(call), 2_001);
    await expect(
      proofs.sdk.verifyElection(ID_A, { checkBallotProofs: true })
    ).rejects.toBeInstanceOf(VerificationLimitError);
    await expect(proofs.sdk.verifyElection(ID_A)).resolves.toMatchObject({ verdict: 'verified' });
    await expect(
      proofs.sdk.planVerification(ID_A, { checkBallotProofs: true })
    ).resolves.toMatchObject({ allowed: false, ballotCount: 2_001, estimatedBytes: 2000 * 2_001 });
  });

  it('turns a throwing module and a malformed report into incomplete', async () => {
    const trap = await sdkWith(() => {
      throw new Error('unreachable executed');
    });
    await expect(trap.sdk.verifyElection(ID_A)).resolves.toMatchObject({
      verdict: 'incomplete',
      error: 'unreachable executed',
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
      [
        'verifiedElection',
        (call: MockVerifierCall) => rawReport(call, { verifiedElection: undefined }),
      ],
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
    // A run that asked for proofs may answer `full`: a stock election has none.
    expect(parseReport(base, { ...context, checkKind: 'fullWithProofs' }).verdict).toBe('verified');
  });

  it('resolves cancelled when the signal aborts', async () => {
    const mod = createMockVerifierModule(call => ({ report: rawReport(call), batches: 50 }), {
      stepMs: 20,
    });
    const sdk = new WardensSDK({
      hubUrl: HUB,
      fetch: hub().fetchImpl,
      trustedWardens: LIST,
      verifier: createWasmVerifier(() => Promise.resolve(mod)),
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

describe('verifier worker', () => {
  const request = {
    hubUrl: HUB,
    electionId: ID_A,
    trustedListText: LIST,
    trustSource: 'user' as const,
    checkBallotProofs: false,
  };

  it('runs checks in the worker and reuses it', async () => {
    const mod = createMockVerifierModule(call => ({ report: rawReport(call), batches: 2 }));
    const spawned: ReturnType<typeof loopbackWorker>[] = [];
    const verifier = createVerifierWorker(() => {
      spawned.push(loopbackWorker(() => Promise.resolve(mod)));
      return spawned[spawned.length - 1];
    });
    const progress: number[] = [];
    const [a, b] = await Promise.all([
      verifier.verifyElection(request, { onProgress: p => progress.push(p.batchesDone) }),
      verifier.checkReceipt({ ...request, pkgDigest: ID_B, expectedParamsHex: 'aa' }),
    ]);
    expect(a).toMatchObject({ verdict: 'verified', checkKind: 'full', tally: [BIG, '3'] });
    expect(b).toMatchObject({ verdict: 'verified', checkKind: 'light' });
    expect(progress).toEqual([1, 2]);
    expect(spawned).toHaveLength(1);
    verifier.dispose?.();
    expect(spawned[0].terminated).toBe(true);
  });

  it('answers incomplete after a trap, discards the worker and recreates it', async () => {
    let trap = true;
    const mod = createMockVerifierModule(call => {
      if (trap) throw new Error('RuntimeError: unreachable');
      return { report: rawReport(call) };
    });
    const spawned: ReturnType<typeof loopbackWorker>[] = [];
    const verifier = createVerifierWorker(() => {
      spawned.push(loopbackWorker(() => Promise.resolve(mod)));
      return spawned[spawned.length - 1];
    });
    await expect(verifier.verifyElection(request)).resolves.toMatchObject({
      verdict: 'incomplete',
      error: 'RuntimeError: unreachable',
    });
    expect(spawned[0].terminated).toBe(true);

    trap = false;
    await expect(verifier.verifyElection(request)).resolves.toMatchObject({ verdict: 'verified' });
    expect(spawned).toHaveLength(2);

    // The worker itself dying (an uncaught trap) is reported through onerror.
    const hang = createVerifierWorker(() => {
      spawned.push(loopbackWorker(() => new Promise(() => undefined)));
      return spawned[spawned.length - 1];
    });
    const pending = hang.verifyElection(request);
    await new Promise(resolve => setTimeout(resolve, 5));
    spawned[2].crash('memory access out of bounds');
    await expect(pending).resolves.toMatchObject({
      verdict: 'incomplete',
      error: 'memory access out of bounds',
    });
    expect(spawned[2].terminated).toBe(true);
  });

  it('terminates the worker on cancel and reports cancelled', async () => {
    const mod = createMockVerifierModule(call => ({ report: rawReport(call), batches: 100 }), {
      stepMs: 10,
    });
    const spawned: ReturnType<typeof loopbackWorker>[] = [];
    const verifier = createVerifierWorker(() => {
      spawned.push(loopbackWorker(() => Promise.resolve(mod)));
      return spawned[spawned.length - 1];
    });
    const controller = new AbortController();
    const report: Promise<Report> = verifier.verifyElection(request, {
      signal: controller.signal,
      onProgress: () => controller.abort(),
    });
    await expect(report).resolves.toMatchObject({ verdict: 'cancelled' });
    expect(spawned[0].terminated).toBe(true);
  });

  it('answers incomplete when the worker cannot be created', async () => {
    const verifier = createVerifierWorker(() => {
      throw new Error('Worker is not defined');
    });
    await expect(verifier.verifyElection(request)).resolves.toMatchObject({
      verdict: 'incomplete',
      error: 'no verifier worker: Worker is not defined',
    });
  });
});
