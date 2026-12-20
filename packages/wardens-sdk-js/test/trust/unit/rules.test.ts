import { createHash } from 'node:crypto';
import {
  NotInitializedError,
  TRUST_RULES,
  TrustAnchorError,
  WardensSDK,
  trustFor,
  type Report,
  type TrustedCall,
} from '../../../src';
import { fakeFetch, ID_A, ID_B, info, pagination, summary } from '../../helpers/fakeHub';
import { mockVerifierRuntime, type MockVerifierCall } from '../../helpers/mockVerifier';

const HUB = 'http://hub.test:8700';
const VALID = `${'11'.repeat(32)} warden-1\n${'22'.repeat(32)} warden-2\n`;
const WRONG = `${'33'.repeat(32)} impostor\n`;
const MALFORMED = 'not a list\n';

const reason = (fn: () => unknown) => {
  try {
    fn();
  } catch (err) {
    return err instanceof TrustAnchorError ? err.reason : 'other';
  }
  return 'runs';
};

/** The trust table of the SDK spec §3: what each call does without a list, and with one. */
const TABLE: Record<TrustedCall, { without: string; with: string }> = {
  prepareElection: { without: 'missing', with: 'list' },
  submitElection: { without: 'missing', with: 'list' },
  createElection: { without: 'missing', with: 'list' },
  waitForReady: { without: 'missing', with: 'list' },
  buildBallot: { without: 'missing', with: 'list' },
  submitBallot: { without: 'missing', with: 'list' },
  castBallot: { without: 'missing', with: 'list' },
  checkReceipt: { without: 'missing', with: 'list' },
  getBallotStatus: { without: 'missing', with: 'list' },
  watchBallotStatus: { without: 'missing', with: 'list' },
  waitForBallotStatus: { without: 'missing', with: 'list' },
  verifyElection: { without: 'missing', with: 'list' },
  waitForResult: { without: 'none', with: 'none' },
  closeElection: { without: 'none', with: 'none' },
  extendTallyDeadline: { without: 'none', with: 'none' },
  watchElection: { without: 'none', with: 'none' },
  csp: { without: 'none', with: 'none' },
  api: { without: 'none', with: 'none' },
  localSigner: { without: 'none', with: 'none' },
  checkSignRequest: { without: 'none', with: 'none' },
  parseReceipt: { without: 'none', with: 'none' },
};

const decide = (call: TrustedCall, hasList: boolean, options = {}) => {
  let out = '';
  const r = reason(() => {
    out = trustFor(call, hasList, options);
  });
  return r === 'runs' ? out : r;
};

describe('the trust table', () => {
  it('covers every entry point of the table, row by row', () => {
    expect(Object.keys(TRUST_RULES).sort()).toEqual(Object.keys(TABLE).sort());
    for (const [call, want] of Object.entries(TABLE) as [TrustedCall, typeof TABLE.api][]) {
      expect([call, decide(call, false)]).toEqual([call, want.without]);
      expect([call, decide(call, true)]).toEqual([call, want.with]);
    }
  });

  it('runs status calls uncertified only with certify: false', () => {
    for (const call of ['getBallotStatus', 'watchBallotStatus', 'waitForBallotStatus'] as const) {
      expect(decide(call, false, { certify: true })).toBe('missing');
      expect(decide(call, false, { certify: false })).toBe('none');
      expect(decide(call, true, { certify: false })).toBe('none');
    }
  });

  it('verifies a result only with a list, or as a self-consistency check', () => {
    expect(decide('waitForResult', false, { verify: true })).toBe('missing');
    expect(decide('waitForResult', true, { verify: true })).toBe('list');
    expect(decide('waitForResult', false, { verify: true, selfConsistency: true })).toBe('hub');
    expect(decide('waitForResult', false, { selfConsistency: true })).toBe('hub_not_allowed');
  });

  it('allows the hub anchor in verification only, and never beside a list', () => {
    expect(decide('verifyElection', false, { selfConsistency: true })).toBe('hub');
    expect(decide('verifyElection', true, { selfConsistency: true })).toBe('hub_not_allowed');
    for (const call of Object.keys(TABLE) as TrustedCall[]) {
      if (call === 'verifyElection' || call === 'waitForResult') continue;
      expect([call, decide(call, false, { selfConsistency: true })]).toEqual([
        call,
        'hub_not_allowed',
      ]);
    }
  });
});

/** An SDK on a fake hub whose mock verifier refutes any list but the valid one. */
const sdkFor = (list: string | undefined) => {
  const calls: MockVerifierCall[] = [];
  const runtime = mockVerifierRuntime(call => {
    calls.push(call);
    const good = call.trustSource === 'hub' || call.trustedListText === VALID;
    return {
      report: {
        verdict: good ? 'verified' : 'refuted',
        hubUrl: call.hubUrl,
        electionId: call.electionId,
        paramsDigest: null,
        manifestHead: null,
        state: null,
        tally: null,
        consistency: null,
        excludedCount: null,
        partials: null,
        countedCount: null,
        checkKind: call.kind === 'checkReceipt' ? 'light' : 'full',
        ballotProofsChecked: false,
        bodiesBoundByFreeze: true,
        warnings: [],
        receipt: null,
        trustSource: call.trustSource,
        trustListSha256:
          call.trustSource === 'hub'
            ? null
            : createHash('sha256').update(call.trustedListText).digest('hex'),
        bytesReceived: 0,
        error: good ? null : 'not in the trusted list',
        errorCode: null,
      },
    };
  });
  const { fetchImpl, urls } = fakeFetch(url =>
    url.pathname.endsWith('/info')
      ? { body: info() }
      : url.pathname.endsWith('/ballots')
        ? { body: { ballots: [], pagination: pagination() } }
        : { body: summary({ params: { maxValue: '1' } }) }
  );
  const sdk = new WardensSDK({
    hubUrl: HUB,
    fetch: fetchImpl,
    trustedWardens: list,
    runtime,
  });
  return { sdk, calls, urls };
};

const outcome = async (run: () => Promise<Report>) => {
  try {
    const report = await run();
    return `${report.verdict}/${report.trustSource}`;
  } catch (err) {
    if (err instanceof TrustAnchorError) return err.reason;
    if (err instanceof NotInitializedError) return 'not_initialized';
    throw err;
  }
};

describe('the trust table through the facade', () => {
  const receipt = { electionId: ID_A, pkgDigest: ID_B, paramsHex: 'aa' };

  it.each([
    ['missing', undefined, 'ok', 'missing', 'verified/hub', 'missing'],
    ['malformed', MALFORMED, 'malformed', 'not_initialized', 'not_initialized', 'not_initialized'],
    ['wrong', WRONG, 'ok', 'refuted/user', 'hub_not_allowed', 'refuted/user'],
    ['valid', VALID, 'ok', 'verified/user', 'hub_not_allowed', 'verified/user'],
  ])('%s list', async (_name, list, init, verify, selfCheck, light) => {
    const { sdk } = sdkFor(list);
    // api.* runs whatever the list, before init too.
    await expect(sdk.api.info()).resolves.toMatchObject({ protocolVersion: 13 });
    const initialized = await sdk.init().then(
      () => 'ok',
      (err: unknown) => (err instanceof TrustAnchorError ? err.reason : 'other')
    );
    expect(initialized).toBe(init);
    expect(await outcome(() => sdk.verifyElection(ID_A))).toBe(verify);
    expect(await outcome(() => sdk.verifyElection(ID_A, { selfConsistency: true }))).toBe(
      selfCheck
    );
    expect(await outcome(() => sdk.checkReceipt(receipt))).toBe(light);
    await expect(sdk.api.elections.get(ID_A)).resolves.toMatchObject({ electionId: ID_A });
  });

  it('sends no list text and trustSource hub for a self-consistency check', async () => {
    const { sdk, calls } = sdkFor(undefined);
    await sdk.init();
    await sdk.verifyElection(ID_A, { selfConsistency: true });
    expect(calls[0]).toMatchObject({ trustSource: 'hub', trustedListText: '' });
  });
});
