import { randomBytes } from 'node:crypto';
import {
  LocalSigner,
  NotInitializedError,
  TrustAnchorError,
  WardensSDK,
  parseReceipt,
  type BuiltBallot,
  type CspIssuer,
  type OrganizerService,
  type PreparedElection,
  type Report,
  type VerifierService,
  type VoterServiceApi,
} from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { bytesToHex } from '../../../src/utils/hex';
import { httpHub, verifiedHandler } from '../../helpers/httpHub';
import { electionConfig, realRuntime } from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';
import { VERIFIED } from '../../helpers/verifiedFixture';

const NOW = VERIFIED.start + 60;
const ID = VERIFIED.electionId;
const LISTS = {
  missing: undefined,
  malformed: 'not a list\n',
  wrong: [1, 2, 3].map(i => `${bytesToHex(randomBytes(32))} warden-${i}`).join('\n'),
  valid: VERIFIED.trusted,
} as const;
type ListState = keyof typeof LISTS;

const RECEIPT = { electionId: ID, pkgDigest: VERIFIED.counted, paramsHex: VERIFIED.paramsHex };
const BALLOT = { electionId: ID, votes: [1, 0], weight: 1 };
const WAIT = { timeoutMs: 3_000, pollIntervalMs: 50 };

interface Fixtures {
  prepared: PreparedElection;
  built: BuiltBallot;
  credential: Uint8Array;
  voterId: string;
  cspKey: Uint8Array;
}

/** What a call came to: a trust or init refusal, a verification failure, a verdict, or ran. */
const outcome = async (run: () => Promise<unknown>): Promise<string> => {
  try {
    const out = await run();
    if (out && typeof out === 'object' && 'verdict' in out) {
      const r = out as Report;
      return `${r.verdict}/${r.trustSource}`;
    }
    if (out && typeof out === 'object' && 'fieldTally' in out) {
      const r = out as { trust: string; fieldTally: unknown };
      return `result:${r.trust}${r.fieldTally ? '+fields' : ''}`;
    }
    return 'ok';
  } catch (err) {
    if (err instanceof TrustAnchorError) return err.reason;
    if (err instanceof NotInitializedError) return 'not_initialized';
    const e = err as { name?: string; reason?: string; cause?: { name?: string } };
    if (e.name === 'VerificationError') return 'verification';
    return `${e.name}${e.reason ? `:${e.reason}` : ''}`;
  }
};

const first = async <T>(gen: AsyncGenerator<T>) => {
  try {
    return ((await gen.next()) as IteratorResult<T, T>).value;
  } finally {
    await gen.return(undefined);
  }
};

type Call = (sdk: WardensSDK, fx: Fixtures) => Promise<unknown>;

const config = (fx: Fixtures) => electionConfig('stock census', undefined, fx.cspKey, NOW);

/** Every public method of the facade and its services. */
const CALLS: Record<string, Call> = {
  'api.info': sdk => sdk.api.info(),
  'api.elections.get': sdk => sdk.api.elections.get(ID),
  parseReceipt: sdk => parseReceipt(JSON.stringify(RECEIPT), { runtime: sdk.runtime() }),
  'organizer.prepareElection': (sdk, fx) => sdk.organizer.prepareElection(config(fx)),
  'organizer.submitElection': (sdk, fx) => sdk.organizer.submitElection(fx.prepared),
  'organizer.createElection': (sdk, fx) => sdk.organizer.createElection(config(fx)),
  createElection: (sdk, fx) => sdk.createElection(config(fx)),
  'organizer.waitForReady': sdk => sdk.organizer.waitForReady(ID, WAIT),
  waitForReady: sdk => sdk.waitForReady(ID, WAIT),
  'organizer.closeElection': sdk => sdk.organizer.closeElection(ID),
  closeElection: sdk => sdk.closeElection(ID),
  'organizer.uploadMetadata': sdk => sdk.organizer.uploadMetadata(ID, new Uint8Array([1])),
  'organizer.extendTallyDeadline': sdk => sdk.organizer.extendTallyDeadline(ID, NOW + 3600),
  'organizer.watchElection': sdk => first(sdk.organizer.watchElection(ID, WAIT)),
  'organizer.signGateInvitations': sdk =>
    sdk.organizer.signGateInvitations(ID, [{ email: 'a@example.org', seed: '11'.repeat(32) }]),
  'organizer.waitForResult': sdk => sdk.organizer.waitForResult(ID, WAIT),
  waitForResult: sdk => sdk.waitForResult(ID, WAIT),
  'waitForResult verify': sdk => sdk.waitForResult(ID, { ...WAIT, verify: true }),
  'waitForResult selfConsistency': sdk =>
    sdk.waitForResult(ID, { ...WAIT, verify: { selfConsistency: true } }),
  'voter.getVoterId': sdk => sdk.voter.getVoterId(),
  'voter.buildBallot': sdk => sdk.voter.buildBallot(BALLOT),
  'voter.submitBallot': (sdk, fx) => sdk.voter.submitBallot(fx.built),
  'voter.castBallot': sdk => sdk.voter.castBallot(BALLOT),
  castBallot: sdk => sdk.castBallot(BALLOT),
  'voter.getBallotStatus': sdk => sdk.voter.getBallotStatus(ID, VERIFIED.counted),
  'voter.getBallotStatus uncertified': sdk =>
    sdk.voter.getBallotStatus(ID, VERIFIED.counted, { certify: false }),
  'voter.watchBallotStatus': sdk => first(sdk.voter.watchBallotStatus(ID, VERIFIED.counted, WAIT)),
  'voter.waitForBallotStatus': sdk => sdk.voter.waitForBallotStatus(ID, VERIFIED.counted, WAIT),
  waitForBallotStatus: sdk => sdk.waitForBallotStatus(ID, VERIFIED.counted, WAIT),
  'verifier.verifyElection': sdk => sdk.verifier.verifyElection(ID),
  verifyElection: sdk => sdk.verifyElection(ID),
  'verifyElection selfConsistency': sdk => sdk.verifyElection(ID, { selfConsistency: true }),
  'verifier.checkReceipt': sdk => sdk.verifier.checkReceipt(RECEIPT),
  checkReceipt: sdk => sdk.checkReceipt(RECEIPT),
  'verifier.describePolicy': sdk => sdk.verifier.describePolicy(ID),
  'verifier.decodeTally': sdk => sdk.verifier.decodeTally(ID, VERIFIED.tally),
  'csp.issueCredential': (sdk, fx) =>
    sdk.csp.issueCredential({ electionId: ID, voterId: fx.voterId }),
  'csp.verifyCredential': (sdk, fx) =>
    sdk.csp.verifyCredential(fx.credential, {
      cspPublicKey: fx.cspKey,
      electionId: ID,
      voterId: fx.voterId,
    }),
};

describe.skipIf(!REAL)('the trust table over the whole facade (SDK spec §3, AC5)', () => {
  let runtime: Runtime;
  let hub: Awaited<ReturnType<typeof httpHub>>;
  let signer: LocalSigner;
  let fx: Fixtures;

  const sdkFor = (state: ListState) =>
    new WardensSDK({
      hubUrl: hub.url,
      trustedWardens: LISTS[state],
      signer,
      runtime,
      clock: () => NOW,
      retry: { attempts: 1, backoffMs: 1 },
    });

  beforeAll(async () => {
    runtime = realRuntime();
    hub = await httpHub(verifiedHandler);
    signer = await LocalSigner.generate({ runtime });
    const valid = sdkFor('valid');
    await valid.init();
    const cspKey = await signer.getPublicKey();
    const voterId = await valid.voter.getVoterId();
    fx = {
      cspKey,
      voterId,
      prepared: await valid.organizer.prepareElection(
        electionConfig('stock census', undefined, cspKey, NOW)
      ),
      built: await valid.voter.buildBallot(BALLOT),
      credential: await valid.csp.issueCredential({ electionId: ID, voterId }),
    };
  });

  afterAll(async () => {
    await hub?.close();
    await signer?.destroy();
    await runtime?.destroy();
  });

  // [missing, malformed, wrong, valid]: what each call came to, against the recorded election.
  // Calls the anchor lets through fail only later, at the hub (a refused POST, not the organizer).
  const EXPECTED: Record<string, [string, string, string, string]> = {
    'api.info': ['ok', 'ok', 'ok', 'ok'],
    'api.elections.get': ['ok', 'ok', 'ok', 'ok'],
    parseReceipt: ['ok', 'ok', 'ok', 'ok'],
    'organizer.prepareElection': [
      'missing',
      'not_initialized',
      'InvalidInputError:committee',
      'ok',
    ],
    'organizer.submitElection': [
      'missing',
      'not_initialized',
      'InvalidInputError:params',
      'ElectionSubmissionError',
    ],
    'organizer.createElection': [
      'missing',
      'not_initialized',
      'InvalidInputError:committee',
      'ElectionSubmissionError',
    ],
    createElection: [
      'missing',
      'not_initialized',
      'InvalidInputError:committee',
      'ElectionSubmissionError',
    ],
    'organizer.waitForReady': ['missing', 'not_initialized', 'verification', 'ok'],
    waitForReady: ['missing', 'not_initialized', 'verification', 'ok'],
    'organizer.closeElection': [
      'InvalidInputError:not_organizer',
      'not_initialized',
      'InvalidInputError:not_organizer',
      'InvalidInputError:not_organizer',
    ],
    closeElection: [
      'InvalidInputError:not_organizer',
      'not_initialized',
      'InvalidInputError:not_organizer',
      'InvalidInputError:not_organizer',
    ],
    'organizer.uploadMetadata': [
      'InvalidInputError:not_organizer',
      'not_initialized',
      'InvalidInputError:not_organizer',
      'InvalidInputError:not_organizer',
    ],
    'organizer.extendTallyDeadline': [
      'InvalidInputError:not_organizer',
      'not_initialized',
      'InvalidInputError:not_organizer',
      'InvalidInputError:not_organizer',
    ],
    'organizer.watchElection': ['ok', 'not_initialized', 'ok', 'ok'],
    // Signs only: nothing is sent, and no list is needed.
    'organizer.signGateInvitations': ['ok', 'not_initialized', 'ok', 'ok'],
    'organizer.waitForResult': [
      'result:hub',
      'not_initialized',
      'verification',
      'result:hub+fields',
    ],
    waitForResult: ['result:hub', 'not_initialized', 'verification', 'result:hub+fields'],
    'waitForResult verify': [
      'missing',
      'not_initialized',
      'verification',
      'result:verified+fields',
    ],
    'waitForResult selfConsistency': [
      'result:hub',
      'not_initialized',
      'hub_not_allowed',
      'hub_not_allowed',
    ],
    'voter.getVoterId': ['ok', 'not_initialized', 'ok', 'ok'],
    'voter.buildBallot': ['missing', 'not_initialized', 'verification', 'ok'],
    'voter.submitBallot': ['missing', 'not_initialized', 'verification', 'BallotSubmissionError'],
    'voter.castBallot': ['missing', 'not_initialized', 'verification', 'BallotSubmissionError'],
    castBallot: ['missing', 'not_initialized', 'verification', 'BallotSubmissionError'],
    'voter.getBallotStatus': ['missing', 'not_initialized', 'verification', 'ok'],
    'voter.getBallotStatus uncertified': ['ok', 'not_initialized', 'ok', 'ok'],
    'voter.watchBallotStatus': ['missing', 'not_initialized', 'verification', 'ok'],
    'voter.waitForBallotStatus': ['missing', 'not_initialized', 'verification', 'ok'],
    waitForBallotStatus: ['missing', 'not_initialized', 'verification', 'ok'],
    'verifier.verifyElection': ['missing', 'not_initialized', 'refuted/user', 'verified/user'],
    verifyElection: ['missing', 'not_initialized', 'refuted/user', 'verified/user'],
    'verifyElection selfConsistency': [
      'verified/hub',
      'not_initialized',
      'hub_not_allowed',
      'hub_not_allowed',
    ],
    'verifier.checkReceipt': ['missing', 'not_initialized', 'refuted/user', 'verified/user'],
    checkReceipt: ['missing', 'not_initialized', 'refuted/user', 'verified/user'],
    // No list: what they return is the hub's word until its paramsDigest is compared.
    'verifier.describePolicy': ['ok', 'not_initialized', 'ok', 'ok'],
    'verifier.decodeTally': ['ok', 'not_initialized', 'ok', 'ok'],
    'csp.issueCredential': ['ok', 'not_initialized', 'ok', 'ok'],
    'csp.verifyCredential': ['ok', 'not_initialized', 'ok', 'ok'],
  };
  const REFUSALS = ['missing', 'malformed', 'hub_not_allowed', 'not_initialized'];

  it('covers every public method of the facade and its services', () => {
    // Record<keyof ...> fails to compile when a service gains a method this table lacks.
    const services: Record<string, Record<string, true>> = {
      organizer: {
        prepareElection: true,
        submitElection: true,
        createElection: true,
        watchElection: true,
        waitForReady: true,
        closeElection: true,
        uploadMetadata: true,
        extendTallyDeadline: true,
        waitForResult: true,
        signGateInvitations: true,
      } satisfies Record<keyof OrganizerService, true>,
      voter: {
        getVoterId: true,
        buildBallot: true,
        submitBallot: true,
        castBallot: true,
        getBallotStatus: true,
        watchBallotStatus: true,
        waitForBallotStatus: true,
      } satisfies Record<keyof VoterServiceApi, true>,
      verifier: {
        verifyElection: true,
        checkReceipt: true,
        describePolicy: true,
        decodeTally: true,
      } satisfies Record<keyof VerifierService, true>,
      csp: { issueCredential: true, verifyCredential: true } satisfies Record<
        keyof CspIssuer,
        true
      >,
    };
    const shortcuts = [
      ...['createElection', 'waitForReady', 'closeElection', 'waitForResult', 'castBallot'],
      ...['waitForBallotStatus', 'verifyElection', 'checkReceipt'],
    ];
    const covered = new Set(Object.keys(CALLS).map(name => name.split(' ')[0]));
    const surface = [
      ...shortcuts,
      ...Object.entries(services).flatMap(([s, m]) => Object.keys(m).map(k => `${s}.${k}`)),
    ];
    for (const method of surface) expect([method, covered.has(method)]).toEqual([method, true]);
    expect(Object.keys(EXPECTED).sort()).toEqual(Object.keys(CALLS).sort());
  });

  it.each((Object.keys(LISTS) as ListState[]).map((state, column) => [state, column] as const))(
    '%s list',
    async (state, column) => {
      const sdk = sdkFor(state);
      expect(await outcome(() => sdk.init())).toBe(state === 'malformed' ? 'malformed' : 'ok');
      for (const [name, call] of Object.entries(CALLS)) {
        const before = hub.requests.length;
        const got = await outcome(() => call(sdk, fx));
        expect([name, got]).toEqual([name, EXPECTED[name][column]]);
        const sent = hub.requests.slice(before);
        // A refused call fails before it asks the hub anything; only an anchored one POSTs.
        if (REFUSALS.includes(got)) expect([name, sent]).toEqual([name, []]);
        if (state !== 'valid') {
          expect([name, sent.filter(r => r.method === 'POST')]).toEqual([name, []]);
        }
      }
    },
    60_000
  );
});
