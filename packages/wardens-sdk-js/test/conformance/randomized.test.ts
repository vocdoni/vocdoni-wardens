/**
 * Randomized outputs (SDK spec §11, conformance 3): election drafts, signatures, and stock,
 * CSP and verified ballots built by the SDK with real keys and fresh randomness. The suite only
 * writes them to $WARDENS_CONFORMANCE_OUT; `check-js` (Rust) verifies each one.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { LocalSigner, type SignRequest, type WardensSigner } from '../../src';
import { expectedJson } from '../../src/organizer/convert';
import type { PreparedElection } from '../../src/organizer';
import { bytesToHex, hexToBytes } from '../../src/utils/hex';
import { creatingHub, harness, type HubHandler } from '../helpers/organizerHub';
import { apiError } from '../helpers/verifiedFixture';
import {
  SHAPES,
  common,
  electionConfigOf,
  realRuntime,
  vector,
  voterOn,
  type ShapeName,
  type Vector,
} from './support';

const out = process.env.WARDENS_CONFORMANCE_OUT;
const c = common();
const runtime = realRuntime();

const keys: object[] = [];
const prepared: object[] = [];
const envelopes: object[] = [];
const requests: object[] = [];

beforeAll(() => {
  if (!out) throw new Error('WARDENS_CONFORMANCE_OUT is not set: run scripts/sdk-conformance.sh');
  mkdirSync(out, { recursive: true });
});

afterAll(async () => {
  await runtime.destroy();
  if (!out) return;
  for (const [name, list] of Object.entries({ keys, prepared, envelopes, requests })) {
    writeFileSync(join(out, `${name}.json`), `${JSON.stringify(list, null, 2)}\n`);
  }
});

/** Wraps a signer: every signature it makes is recorded as a `keys.json` entry. */
const recording = (inner: WardensSigner, pkHex: string, seedHex: string): WardensSigner => ({
  algorithm: inner.algorithm,
  getPublicKey: () => inner.getPublicKey(),
  sign: async (request: SignRequest) => {
    const sig = await inner.sign(request);
    keys.push({
      pkHex,
      seedHex,
      tag: request.tag,
      bodyHex: bytesToHex(request.body),
      signatureHex: bytesToHex(sig),
    });
    return sig;
  },
});

describe.each(SHAPES)('%s', (shape: ShapeName) => {
  const v: Vector = vector(shape);

  it.each([0, 1])(
    'prepares, creates, closes and extends an election with a fresh organizer key (%i)',
    async () => {
      // The seed is exported so check-js can tie each signature to its key.
      const organizer = await LocalSigner.generate({ runtime, extractable: true });
      const seed = await organizer.exportSeed();
      const pk = await organizer.getPublicKey();
      const signer = recording(organizer, bytesToHex(pk), bytesToHex(seed));
      const hub = creatingHub(req => {
        if (req.method !== 'POST') return undefined;
        if (req.path.endsWith('/close')) return { body: hexToBytes(v.closedHex) };
        if (req.path.endsWith('/extend')) return { body: hexToBytes(v.extendedHex) };
        return undefined;
      });
      const handler: HubHandler = hub.handler;
      const make = (clock: number) =>
        harness({ runtime, handler, signer, list: c.trustedList, clock: () => clock });

      const draft: PreparedElection = await make(v.now).organizer.prepareElection(
        electionConfigOf(v, c.cspPkHex)
      );
      prepared.push({
        shape,
        organizerPkHex: bytesToHex(pk),
        now: v.now,
        trustedList: c.trustedList,
        paramsHex: draft.paramsHex,
        censusHex: bytesToHex(draft.census),
        policyHex: draft.policy ? bytesToHex(draft.policy.bytes) : null,
        describe: expectedJson(draft),
      });

      hub.state.censusLength = draft.census.length;
      const created = await make(v.now).organizer.submitElection(draft, {
        installPolicy: hub.installPolicy,
        policyTimeoutMs: 5_000,
      });
      await make(v.now + 700).organizer.closeElection(created.electionId);
      await make(v.now + 700).organizer.extendTallyDeadline(created.electionId, v.now + 4_000);
      await organizer.destroy();
    }
  );

  // Stock ballots are cheap, so two voters; a verified ballot carries a STARK proof, so one.
  const voters = v.verified ? [3] : [1, 2];
  it.each(voters)('builds and sends a ballot of voter %i', async index => {
    const voter = c.voters[index];
    const key = await LocalSigner.fromSeed(voter.seedHex, { runtime });
    const signer = recording(key, voter.pkHex, voter.seedHex);
    const quarantined = {
      status: 422,
      bytes: apiError('BatchRejected', '', [{ position: 0, error: 'Quarantined' }]),
    };
    const answers = new Map<string, string | null>([
      [`/v1/elections/${v.electionId}`, v.infoHex],
      [`/v1/elections/${v.electionId}/policy`, v.policyHex],
      [`/v1/elections/${v.electionId}/census`, v.csp ? null : v.censusHex],
    ]);
    const env = voterOn(runtime, c.trustedList, signer, v.now + 7, req => {
      if (req.method === 'POST') return quarantined;
      const hex = answers.get(req.path);
      return hex ? { bytes: hexToBytes(hex) } : { status: 404, bytes: apiError('NotFound') };
    });
    let envelope: Uint8Array | undefined;
    const result = await env.voter.castBallot(
      {
        electionId: v.electionId,
        votes: v.verified ? [1, 2, 0] : [3, 4],
        credential: v.credentials?.[index].credentialHex,
      },
      {
        onBuilt: built => {
          envelope = built.envelope;
        },
      }
    );
    expect(result.status).toBe('quarantined');
    const post = env.seen.filter(r => r.method === 'POST');
    expect(post).toHaveLength(1);
    if (!envelope || !post[0].body) throw new Error('no ballot was built or sent');
    envelopes.push({
      shape,
      infoHex: v.infoHex,
      trustedList: c.trustedList,
      censusHex: v.csp ? null : v.censusHex,
      policyHex: v.policyHex,
      envelopeHex: bytesToHex(envelope),
      pkgDigestHex: result.pkgDigest,
    });
    requests.push({
      electionId: v.electionId,
      envelopeHex: bytesToHex(envelope),
      requestHex: bytesToHex(post[0].body),
    });
    env.close();
    await key.destroy();
  });
});
