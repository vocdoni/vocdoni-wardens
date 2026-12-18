import { VerificationError, metadataNonce, type MetadataDraft } from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import {
  apiError,
  creatingHub,
  electionConfig,
  harness,
  keys,
  realRuntime,
  wardenSet,
  watchedSigner,
  type HubAnswer,
  type HubRequest,
} from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';

const DRAFT: MetadataDraft = {
  title: 'Board 2027',
  description: 'Two questions.',
  questions: [
    {
      title: 'Chair',
      description: '',
      type: 'single',
      options: [
        { title: 'Ana', description: '' },
        { title: 'Ben', description: '' },
      ],
      blank: true,
    },
    {
      title: 'Order',
      description: '',
      type: 'ranked',
      options: [
        { title: 'X', description: '' },
        { title: 'Y', description: '' },
        { title: 'Z', description: '' },
      ],
    },
  ],
  access: 'links',
};

describe.skipIf(!REAL)('createElection with a description, on the real WASM', () => {
  let runtime: Runtime;
  let signer: Awaited<ReturnType<typeof keys>>['signer'];
  let cspPublicKey: Uint8Array;
  const set = wardenSet();

  beforeAll(async () => {
    runtime = realRuntime();
    ({ signer, cspPublicKey } = await keys(runtime));
  });
  afterAll(() => runtime.destroy());

  const setup = (metadata: (n: number, req: HubRequest) => HubAnswer | undefined) => {
    let n = 0;
    const hub = creatingHub(req =>
      req.method === 'POST' && req.path.endsWith('/metadata') ? metadata(n++, req) : undefined
    );
    return { ...harness({ runtime, handler: hub.handler, signer, list: set.list }), creating: hub };
  };
  const config = (over: object = {}) => {
    const base = electionConfig('stock census', set.committee, cspPublicKey);
    return { ...base, ballot: undefined, metadata: DRAFT, ...over };
  };

  it('binds the document through the nonce, lays out the ballot and uploads the bytes', async () => {
    const h = setup(() => ({ body: new Uint8Array(0) }));
    const created = await h.organizer.createElection(config());
    expect(created.metadataUploaded).toBe(true);
    const doc = created.metadata as Uint8Array;
    expect(created.params.organizerNonce).toBe(await metadataNonce(doc, { runtime }));
    expect([created.params.numFields, created.params.maxValue]).toEqual([6, 2n]);
    const upload = h.hub.requests.filter(r => r.path.endsWith('/metadata'));
    expect(upload.map(r => r.path)).toEqual([`/v1/elections/${created.electionId}/metadata`]);
    expect(upload[0].body).toEqual(doc);
    expect(JSON.parse(new TextDecoder().decode(doc))).toMatchObject({ v: 1, title: 'Board 2027' });
  });

  it('tries a 404 or 5xx again with backoff, then reports the upload failed', async () => {
    const flaky = setup(n => (n < 2 ? { status: 404, body: apiError('NotFound') } : {}));
    expect((await flaky.organizer.createElection(config())).metadataUploaded).toBe(true);
    expect(flaky.time.state.sleeps).toEqual([500, 1000]);
    const down = setup(() => ({ status: 503, body: new Uint8Array(0) }));
    const created = await down.organizer.createElection(config());
    expect(created.metadataUploaded).toBe(false);
    expect(down.hub.requests.filter(r => r.path.endsWith('/metadata'))).toHaveLength(4);
    // A refusal that would not change is not tried again.
    const refused = setup(() => ({ status: 409, body: apiError('Conflict', 'metadata_mismatch') }));
    expect((await refused.organizer.createElection(config())).metadataUploaded).toBe(false);
    expect(refused.hub.requests.filter(r => r.path.endsWith('/metadata'))).toHaveLength(1);
  });

  it("uploads the description again, and refuses bytes that are not the election's", async () => {
    const h = setup(n => (n < 5 ? { status: 503, body: new Uint8Array(0) } : {}));
    const created = await h.organizer.createElection(config(), {
      onPrepared: p => {
        h.creating.state.censusLength = p.census.length;
      },
    });
    expect(created.metadataUploaded).toBe(false);
    const doc = created.metadata as Uint8Array;
    const posts = () => h.hub.requests.filter(r => r.path.endsWith('/metadata')).length;
    const other = new TextEncoder().encode(
      new TextDecoder().decode(doc).replace('Board 2027', 'Board 2028')
    );
    const before = posts();
    await expect(h.organizer.uploadMetadata(created.electionId, other)).rejects.toBeInstanceOf(
      VerificationError
    );
    expect(posts()).toBe(before);
    expect(await h.organizer.uploadMetadata(created.electionId, doc)).toBe(true);
    expect(posts()).toBe(before + 2);
  });

  it('refuses a description that does not fit the params before any POST', async () => {
    for (const over of [
      { eligibility: { type: 'csp', cspPublicKey, maxVoters: 8 } },
      { ballot: { type: 'stock', numFields: 6, maxValue: 3n } },
      { metadata: { ...DRAFT, access: 'open', gate: 'https://gate.example' } },
    ]) {
      const h = setup(() => ({}));
      await expect(h.organizer.createElection(config(over))).rejects.toBeInstanceOf(
        VerificationError
      );
      expect(h.hub.requests.filter(r => r.method === 'POST')).toEqual([]);
    }
    // Without createElection, a description needs its nonce.
    const h = setup(() => ({}));
    await expect(h.organizer.prepareElection(config())).rejects.toMatchObject({
      name: 'InvalidInputError',
      reason: 'config',
    });
  });

  it('signs a gate invitation list through the signer contract', async () => {
    const watched = watchedSigner(signer);
    const hub = creatingHub();
    const h = harness({ runtime, handler: hub.handler, signer: watched.signer, list: set.list });
    const id = 'ab'.repeat(32);
    const sig = await h.organizer.signGateInvitations(id, [
      { email: 'Ana@Example.org', seed: new Uint8Array(32).fill(1) },
    ]);
    expect(sig).toHaveLength(3309);
    expect(watched.requests.map(r => [r.purpose, r.tag, r.body.length])).toEqual([
      ['gate-invitations', 'gate/invitations', 64],
    ]);
    expect(h.hub.requests).toEqual([]);
  });
});
