/**
 * Descriptions, the three access modes and verification codes on the docker test network (run by
 * docker/e2e.sh after the explorer suite). Skipped unless WARDENS_E2E=1 and GATE_URL are set.
 *
 *   STOCK_HUB_URL, TRUSTED_DIR   the stock hub and the trusted lists
 *   GATE_URL                     the gate, as this container reaches it
 *   GATE_OUTBOX                  the gate's mail outbox, mounted read-only
 */
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type * as Sdk from '../../src';
import { hexToBytes } from './helpers/bytes';

interface Mail {
  to: string[];
  subject: string;
  text: string;
}

const E2E = process.env.WARDENS_E2E === '1' && !!process.env.GATE_URL;
const need = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`the gate e2e needs ${name}`);
  return value;
};
const DIST = new URL('../../dist/index.node.mjs', import.meta.url);
const HOUR_MS = 3600_000;

const question = (type: 'single' | 'ranked'): Sdk.MetadataQuestion => ({
  title: type === 'single' ? 'Chair' : 'Order',
  description: '',
  type,
  options: ['A', 'B', 'C'].map(title => ({ title, description: '' })),
  ...(type === 'single' ? { blank: true } : {}),
});

describe.skipIf(!E2E)('descriptions, access modes and codes on the docker network', () => {
  let S: typeof Sdk;
  let runtime: Sdk.WardensRuntime;
  let hubUrl: string;
  let trusted: string;
  let gate: Sdk.GateClient;
  let outbox: string;
  const sdks: Sdk.WardensSDK[] = [];
  const keys: Sdk.LocalSigner[] = [];

  const sdkFor = async (signer?: Sdk.WardensSigner) => {
    const sdk = new S.WardensSDK({ hubUrl, runtime, trustedWardens: trusted, signer });
    sdks.push(sdk);
    await sdk.init();
    return sdk;
  };
  const key = async (seed?: Uint8Array) => {
    const k = seed
      ? await S.LocalSigner.fromSeed(seed, { runtime })
      : await S.LocalSigner.generate({ runtime, extractable: true });
    keys.push(k);
    return k;
  };
  const metadata = (access: Sdk.AccessMode): Sdk.MetadataDraft => ({
    title: `E2E ${access}`,
    description: 'Two questions.',
    questions: [question('single'), question('ranked')],
    access,
    ...(access === 'open' ? { gate: 'http://localhost:8095' } : {}),
  });

  /** Votes, votes again, closes; the result reads by question and the code verifies. */
  const voteAndCheck = async (
    organizer: Sdk.WardensSDK,
    id: string,
    voters: { sdk: Sdk.WardensSDK; credential?: () => Promise<Uint8Array> }[]
  ) => {
    const doc = await organizer.api.elections.metadata(id);
    if (!doc) throw new Error('the election has no description');
    expect(doc.metadata.title).toMatch(/^E2E /);
    const cast = async (v: (typeof voters)[number], answers: number[][]) => {
      const votes = await S.encodeAnswers(doc, answers, { runtime });
      const credential = v.credential ? await v.credential() : undefined;
      return v.sdk.castBallot({ electionId: id, votes, credential });
    };
    const first = await Promise.all(voters.map(v => cast(v, [[0], [0, 1, 2]])));
    // The first voter changes its vote; the final ballot is the counted one.
    const revote = await cast(voters[0], [[3], [2, 1, 0]]);
    expect(revote.status).toBe('queued');
    const logged = await voters[0].sdk.waitForBallotStatus(id, revote.pkgDigest);
    expect(logged).toMatchObject({ status: 'logged', certified: true });
    await organizer.closeElection(id);
    const result = await organizer.waitForResult(id, { timeoutMs: 300_000 });
    expect(result.state).toBe('finished');
    const detail = await organizer.api.elections.get(id);
    const view = await organizer.api.elections.result(id);
    expect(view.countedCount).toBe(voters.length);
    const read = await S.decodeTally(
      doc,
      detail.paramsHex,
      view.tally ?? [],
      view.countedCount ?? 0,
      { runtime }
    );
    expect(read.every(q => q.consistent)).toBe(true);
    // Chair: everyone but the revoter on A, the revoter blank.
    expect(read[0].options.map(o => o.value)).toEqual([BigInt(voters.length - 1), 0n, 0n, 1n]);
    const code = await S.encodeReceiptCode(revote.receipt, { runtime });
    expect(S.isReceiptCode(code)).toBe(true);
    const report = await organizer.verifyElection(id, { receipt: code });
    expect(report).toMatchObject({ verdict: 'verified' });
    expect(report.receipt).toMatchObject({ counted: true, pinned: true });
    const superseded = await S.encodeReceiptCode(first[0].receipt, { runtime });
    const old = await organizer.verifyElection(id, { receipt: superseded });
    expect(old.receipt).toMatchObject({ counted: false, finalForVoter: false });
  };

  beforeAll(async () => {
    hubUrl = need('STOCK_HUB_URL');
    trusted = await readFile(join(need('TRUSTED_DIR'), 'stock.txt'), 'utf8');
    outbox = need('GATE_OUTBOX');
    S = (await import(DIST.href)) as typeof Sdk;
    runtime = S.createRuntime();
    gate = new S.GateClient({ url: need('GATE_URL') });
  });

  afterAll(async () => {
    for (const sdk of sdks) await sdk.destroy();
    for (const k of keys) await k.destroy();
    await runtime?.destroy();
  });

  it('links: the organizer hands out keys, voters vote and revote', async () => {
    const organizer = await sdkFor(await key());
    const voterKeys = await Promise.all([1, 2, 3].map(() => key()));
    const created = await organizer.createElection({
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + HOUR_MS),
      eligibility: {
        type: 'census',
        voters: await Promise.all(
          voterKeys.map(async k => ({ publicKey: await k.getPublicKey() }))
        ),
      },
      metadata: metadata('links'),
    });
    expect(created.metadataUploaded).toBe(true);
    await organizer.waitForReady(created.electionId);
    const list = await organizer.api.elections.list({ limit: 100 });
    expect(list.elections.find(e => e.electionId === created.electionId)?.title).toBe('E2E links');
    const voters = await Promise.all(voterKeys.map(async k => ({ sdk: await sdkFor(k) })));
    await voteAndCheck(organizer, created.electionId, voters);
  });

  it('email: the gate mails each voter its link, the voter votes from it', async () => {
    const organizer = await sdkFor(await key());
    const seeds = [1, 2, 3].map(i => new Uint8Array(32).fill(0x50 + i));
    const voterKeys = await Promise.all(seeds.map(s => key(new Uint8Array(s))));
    const created = await organizer.createElection({
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + HOUR_MS),
      eligibility: {
        type: 'census',
        voters: await Promise.all(
          voterKeys.map(async k => ({ publicKey: await k.getPublicKey() }))
        ),
      },
      metadata: metadata('email'),
    });
    const id = created.electionId;
    await organizer.waitForReady(id);
    const invitations = seeds.map((seed, i) => ({ email: `voter${i}@example.org`, seed }));
    const results = await gate.sendInvitations({
      electionId: id,
      solution: await S.solveChallenge(await gate.challenge()),
      invitations,
      signature: await organizer.organizer.signGateInvitations(id, invitations),
    });
    expect(results.map(r => r.status)).toEqual(['sent', 'sent', 'sent']);
    // Each mail carries the link with the voter's key after `#`; the voter votes from it.
    const mails = await Promise.all(
      (await readdir(outbox)).map(
        async f => JSON.parse(await readFile(join(outbox, f), 'utf8')) as Mail
      )
    );
    const voters = [];
    for (const inv of invitations) {
      const mail = mails.find(m => m.to[0] === inv.email && m.text.includes(id));
      expect(mail?.subject).toBe('You are invited to vote: E2E email');
      const seedHex = /#([0-9a-f]{64})/.exec(mail?.text ?? '')?.[1] ?? '';
      expect(seedHex).toHaveLength(64);
      voters.push({ sdk: await sdkFor(await key(hexToBytes(seedHex))) });
    }
    await voteAndCheck(organizer, id, voters);
  });

  it('open: one link, a challenge per credential, a revote asks again', async () => {
    const config = await gate.config();
    const organizer = await sdkFor(await key());
    const created = await organizer.createElection({
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + HOUR_MS),
      eligibility: { type: 'csp', cspPublicKey: config.cspPublicKey, maxVoters: 8 },
      metadata: metadata('open'),
    });
    const id = created.electionId;
    await organizer.waitForReady(id);
    const voters = await Promise.all(
      [1, 2].map(async () => {
        const sdk = await sdkFor(await key());
        const voterId = await sdk.voter.getVoterId();
        const credential = async () =>
          gate.requestCredential({
            electionId: id,
            voterId,
            solution: await S.solveChallenge(await gate.challenge()),
          });
        return { sdk, credential };
      })
    );
    await voteAndCheck(organizer, id, voters);
  });
});
