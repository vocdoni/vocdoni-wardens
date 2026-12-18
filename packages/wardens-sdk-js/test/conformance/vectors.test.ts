/**
 * Byte equality with the Rust vectors (SDK spec §11, conformance 2): every deterministic function
 * of the SDK, run on the real WASM against `test/fixtures/vectors`, which the Rust test pins.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  ADMISSION_ERROR_CODES,
  HUB_ERROR_CODES,
  LocalSigner,
  PROTOCOL_VERSIONS,
  WasmError,
  createRuntime,
  publicKeyToVoterId,
} from '../../src';
import { CspIssuer } from '../../src/csp';
import { expectedJson, preparedOf } from '../../src/organizer/convert';
import { wasmApiErrorDecoder } from '../../src/runtime/decoders';
import type { Runtime } from '../../src/runtime/runtime';
import { bytesToHex, hexToBytes } from '../../src/utils/hex';
import type { BuiltBallot } from '../../src/voter';
import { apiError, harness, type HubAnswer } from '../helpers/organizerHub';
import { REAL } from '../helpers/runtimeEnv';
import {
  SHAPES,
  answeringSigner,
  common,
  expectedSigning,
  realRuntime,
  signingOf,
  vector,
  voterOn,
  type Vector,
} from './support';

const bytes = (hex: string) => hexToBytes(hex);
const c = common();
const runtime = realRuntime();
// Every path any flow below requested, checked against the Rust hub's route table at the end.
const requested = new Set<string>();

afterAll(() => runtime.destroy());

/** The hub of one vector election: the Rust bytes for each route the SDK reads or writes. */
const hubFor =
  (v: Vector) =>
  (req: { method: string; path: string }): HubAnswer => {
    if (req.path.startsWith('/explorer/')) {
      // No explorer here: the status stays the protocol route's.
      const body = new TextEncoder().encode(JSON.stringify({ error: 'not found', code: 4044 }));
      return { status: 404, body, headers: { 'content-type': 'application/json' } };
    }
    requested.add(req.path);
    const id = `/v1/elections/${v.electionId}`;
    const ok = (hex: string) => ({ body: bytes(hex) });
    if (req.method === 'POST') {
      if (req.path === '/v1/elections') return ok(v.createdHex);
      if (req.path === `${id}/close`) return ok(v.closedHex);
      if (req.path === `${id}/extend`) return ok(v.extendedHex);
      if (req.path === `${id}/batches` && v.ballot) return ok(v.ballot.queuedHex);
    } else if (req.path === id) {
      return ok(v.infoHex);
    } else if (v.ballot && req.path === `${id}/packages/${v.ballot.pkgDigestHex}`) {
      return ok(v.ballot.statusHex);
    } else if (v.ballot && req.path === `${id}/batches/0/digests`) {
      return ok(v.ballot.digestsHex);
    } else if (req.path === `${id}/policy` && v.policyHex) {
      return ok(v.policyHex);
    }
    return { status: 404, body: apiError('NotFound') };
  };

describe('the real WASM and its loader', () => {
  it('passes its self test and speaks the versions of the vectors', async () => {
    expect(REAL).not.toBeNull();
    expect(await runtime.call('self_test', [])).toBe('ok');
    expect(JSON.parse(await runtime.call('versions', []))).toEqual(c.versions);
    expect(PROTOCOL_VERSIONS).toMatchObject({
      protocol: c.versions.protocolVersion,
      params: c.versions.paramsVersion,
      package: c.versions.packageVersion,
      envelope: c.versions.envelopeVersion,
      policy: c.versions.policyVersion,
    });
    expect(bytesToHex(Uint8Array.from(PROTOCOL_VERSIONS.proofSuite))).toBe(c.versions.proofSuite);
    expect([...HUB_ERROR_CODES]).toEqual(c.versions.errorCodes);
    expect([...ADMISSION_ERROR_CODES]).toEqual(c.versions.admissionErrors);
  });

  it('ships no test hook, and its loader refuses the test-hooks artifact', async () => {
    const dir = (name: string) => fileURLToPath(new URL(`../../${name}/`, import.meta.url));
    const glue = readFileSync(`${dir('wasm')}wardens_sdk_wasm.js`, 'utf8');
    expect(glue).not.toContain('envelope_ciphertexts');
    const hooks = JSON.parse(readFileSync(`${dir('wasm-test-hooks')}manifest.json`, 'utf8')) as {
      file: string;
      variant: string;
    };
    expect(hooks.variant).toBe('test-hooks');
    const loaded = createRuntime({ wasm: `${dir('wasm-test-hooks')}${hooks.file}` }) as Runtime;
    try {
      const err = await loaded.call('self_test', []).then(
        () => null,
        (e: unknown) => e
      );
      expect(err).toBeInstanceOf(WasmError);
      expect(err).toMatchObject({ reason: 'integrity' });
    } finally {
      await loaded.destroy();
    }
    const pinned = REAL?.sha256 ?? '';
    const shipped = createHash('sha256')
      .update(readFileSync(REAL?.wasm ?? ''))
      .digest('hex');
    expect(shipped).toBe(pinned);
  });
});

describe('keys, signatures and decoders', () => {
  it('derives the vectors public keys and voter ids from their seeds', async () => {
    const organizer = await LocalSigner.fromSeed(c.organizerSeedHex, { runtime });
    expect(bytesToHex(await organizer.getPublicKey())).toBe(c.organizerPkHex);
    const csp = await LocalSigner.fromSeed(c.cspSeedHex, { runtime });
    expect(bytesToHex(await csp.getPublicKey())).toBe(c.cspPkHex);
    for (const voter of c.voters) {
      const key = await LocalSigner.fromSeed(voter.seedHex, { runtime });
      const pk = await key.getPublicKey();
      expect(bytesToHex(pk)).toBe(voter.pkHex);
      expect(await publicKeyToVoterId(pk, { runtime })).toBe(voter.voterId);
      await key.destroy();
    }
    await Promise.all([organizer.destroy(), csp.destroy()]);
  });

  it('builds the signing message and verifies the recorded signature', async () => {
    const { tag, bodyHex, signatureHex, messageHex } = c.signature;
    expect(bytesToHex(await runtime.call('signing_message', [tag, bytes(bodyHex)]))).toBe(
      messageHex
    );
    await runtime.call('verify_signature', [
      bytes(c.organizerPkHex),
      tag,
      bytes(bodyHex),
      bytes(signatureHex),
    ]);
    const bad = bytes(signatureHex);
    bad[0] ^= 1;
    await expect(
      runtime.call('verify_signature', [bytes(c.organizerPkHex), tag, bytes(bodyHex), bad])
    ).rejects.toBeDefined();
  });

  it('decodes every answer of the vectors as Rust did', async () => {
    const decode = wasmApiErrorDecoder(() => runtime);
    for (const e of c.apiErrors) expect(await decode(bytes(e.hex))).toEqual(e.decoded);
    for (const s of c.packageStatuses) {
      expect(JSON.parse(await runtime.call('decode_package_status', [bytes(s.hex)]))).toEqual(
        s.decoded
      );
    }
    for (const [op, v] of [
      ['decode_result', c.result],
      ['decode_result', c.resultFailed],
      ['decode_wardens', c.wardens],
    ] as const) {
      expect(JSON.parse(await runtime.call(op, [bytes(v.hex)]))).toEqual(v.decoded);
    }
    await expect(runtime.call('receipt_check', [c.receiptRejected.json])).rejects.toMatchObject({
      reason: c.receiptRejected.kind,
    });
  });
});

describe.each(SHAPES)('%s', shape => {
  const v = vector(shape);
  const organizerKey = bytes(c.organizerPkHex);
  const census = bytes(v.censusHex);
  const policy = v.policyHex ? bytes(v.policyHex) : null;

  it('re-derives the draft: canonical params, census, policy and description', async () => {
    const set = await runtime.call('trusted_parse', [c.trustedList]);
    const out = await runtime.call('prepared_check', [
      bytes(v.paramsHex),
      census,
      policy,
      organizerKey,
      set,
      BigInt(v.now),
      JSON.stringify(v.prepared),
    ]);
    expect(bytesToHex(out.params)).toBe(v.paramsHex);
    expect(bytesToHex(out.census)).toBe(v.censusHex);
    expect(out.policy ? bytesToHex(out.policy) : null).toBe(v.policyHex);
    expect(JSON.parse(out.describe)).toEqual(v.prepared);
    const prepared = preparedOf(v.prepared, census, policy);
    expect(JSON.parse(expectedJson(prepared))).toEqual(v.prepared);
    expect(JSON.parse(await runtime.call('election_create_signing', [bytes(v.paramsHex)]))).toEqual(
      v.createSigning
    );
    expect(JSON.parse(await runtime.call('decode_election_state', [bytes(v.infoHex)]))).toEqual(
      v.electionState
    );
  });

  it('creates, closes and extends with the Rust request bytes', async () => {
    const sigs: Record<string, string> = {
      'create-election': v.createSignatureHex,
      'close-election': v.closeSignatureHex,
      'extend-tally-deadline': v.extendSignatureHex,
    };
    const { signer, requests } = answeringSigner(c.organizerPkHex, r => sigs[r.purpose]);
    const make = (clock: number) =>
      harness({ runtime, handler: hubFor(v), signer, list: c.trustedList, clock: () => clock });

    const create = make(v.now);
    const created = await create.organizer.submitElection(preparedOf(v.prepared, census, policy), {
      policyTimeoutMs: 5_000,
    });
    expect(created).toMatchObject({ electionId: v.electionId, paramsHex: v.paramsHex });
    expect(created.state).toBe(v.created.state);
    expect(create.hub.posts().map(p => bytesToHex(p.body))).toEqual([v.createRequestHex]);

    const close = make(v.issuedAt);
    expect(await close.organizer.closeElection(v.electionId)).toMatchObject({
      electionId: v.electionId,
      state: v.closed.state,
    });
    expect(close.hub.posts().map(p => bytesToHex(p.body))).toEqual([v.closeRequestHex]);

    const extend = make(v.now);
    expect(await extend.organizer.extendTallyDeadline(v.electionId, v.tallyDeadline)).toEqual({
      tallyDeadline: Number(v.extended.tallyDeadline),
    });
    expect(extend.hub.posts().map(p => bytesToHex(p.body))).toEqual([v.extendRequestHex]);

    expect(requests.map(signingOf)).toEqual([
      expectedSigning(v.createSigning),
      expectedSigning(v.closeSigning),
      expectedSigning(v.extendSigning),
    ]);
  });

  it.runIf(v.csp)('issues the Rust credentials from the recorded signatures', async () => {
    const creds = v.credentials ?? [];
    expect(creds).toHaveLength(4);
    for (const cred of creds) {
      const { signer, requests } = answeringSigner(c.cspPkHex, () => cred.signatureHex);
      const issuer = new CspIssuer({
        signer,
        call: (op, args) => runtime.call(op, args),
        requireInit: () => undefined,
      });
      const got = await issuer.issueCredential({
        electionId: v.electionId,
        voterId: cred.voterId,
        weight: BigInt(cred.weight),
      });
      expect(bytesToHex(got)).toBe(cred.credentialHex);
      expect(requests.map(signingOf)).toEqual([expectedSigning(cred.signing)]);
      expect(
        await issuer.verifyCredential(got, {
          cspPublicKey: c.cspPkHex,
          electionId: v.electionId,
          voterId: cred.voterId,
        })
      ).toBe(BigInt(cred.weight));
    }
  });

  it.runIf(!v.verified)(
    'submits the Rust envelope as the Rust request, then certifies it from the batch digests',
    async () => {
      const b = v.ballot;
      if (!b) throw new Error('the vector has no ballot');
      const built: BuiltBallot = {
        electionId: v.electionId,
        pkgDigest: b.pkgDigestHex,
        voterId: c.voters[1].voterId,
        castAt: Number(b.castAt),
        weight: BigInt(b.weight),
        envelope: bytes(b.envelopeHex),
        proofBytes: 0,
        receipt: { electionId: v.electionId, pkgDigest: b.pkgDigestHex, paramsHex: v.paramsHex },
      };
      const { signer } = answeringSigner(c.voters[1].pkHex, () => {
        throw new Error('submitBallot never signs');
      });
      const env = voterOn(runtime, c.trustedList, signer, v.now + 7, req => {
        const answer = hubFor(v)(req);
        if (answer === 'drop' || answer === 'hang') throw new Error('unreachable');
        return { bytes: answer.body, status: answer.status };
      });
      const sent: string[] = [];
      const result = await env.voter.submitBallot(built, {});
      for (const r of env.seen) {
        requested.add(r.path);
        if (r.method === 'POST' && r.body) sent.push(bytesToHex(r.body));
      }
      expect(sent).toEqual([b.requestHex]);
      expect(b.submitted.outcomes).toMatchObject([{ outcome: 'queued', seq: 0 }]);
      expect(result).toMatchObject({ status: 'queued', pkgDigest: b.pkgDigestHex, batchNo: null });
      const status = await env.voter.getBallotStatus(v.electionId, b.pkgDigestHex);
      expect(status).toMatchObject({
        status: 'logged',
        batchNo: b.certified.batchNo,
        position: b.certified.position,
        certified: true,
      });
      env.close();
    }
  );
});

describe('routes', () => {
  it('every path the SDK requested is a route of the Rust hub', () => {
    const templates = Object.entries(c.versions.routes).map(
      ([name, t]) => [name, new RegExp(`^${t.replace(/\{[^}]+\}/g, '[^/]+')}$`)] as const
    );
    const hit = new Set<string>();
    for (const path of requested) {
      const match = templates.filter(([, re]) => re.test(path));
      expect(match.length, path).toBeGreaterThan(0);
      match.forEach(([name]) => hit.add(name));
    }
    for (const name of [
      'elections',
      'election',
      'close',
      'extend',
      'batches',
      'policy',
      'package',
      'batchDigests',
    ]) {
      expect(hit, name).toContain(name);
    }
  });
});
