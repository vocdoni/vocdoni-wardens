import { randomBytes } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import {
  ConfigError,
  InvalidInputError,
  LocalSigner,
  SignerError,
  checkSignRequest,
  createRuntime,
  publicKeyToVoterId,
  type RuntimeOptions,
  type SignRequest,
} from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { bytesToHex } from '../../../src/utils/hex';
import { blake3 } from '../../helpers/blake3';
import { spyWorker, type SpyWorker } from '../../helpers/fakeRuntime';
import {
  TAGS,
  ballotRequest,
  closeRequest,
  createRequest,
  credentialRequest,
  extendRequest,
  publicPackage,
  signingMessage,
  stockParams,
  voterIdOf,
} from '../../helpers/signRequests';
import { REAL, REAL_WASM, REAL_WORKER } from '../../helpers/runtimeEnv';

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

const flip = (bytes: Uint8Array, at = bytes.length - 1) => {
  const out = bytes.slice();
  out[at] ^= 1;
  return out;
};

describe('the test BLAKE3', () => {
  it('matches the reference digests', () => {
    expect(bytesToHex(blake3(new Uint8Array()))).toBe(
      'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    );
    expect(bytesToHex(blake3(new TextEncoder().encode('abc')))).toBe(
      '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'
    );
  });
});

describe.skipIf(!REAL)('signers on the real WASM', () => {
  let runtimes: Runtime[] = [];
  const make = (options: RuntimeOptions = {}) => {
    const runtime = createRuntime({
      wasm: REAL_WASM,
      workerFactory: () => new Worker(REAL_WORKER),
      ...options,
    }) as Runtime;
    runtimes.push(runtime);
    return runtime;
  };

  afterEach(async () => {
    await Promise.all(runtimes.map(r => r.destroy()));
    runtimes = [];
  });

  // An organizer, a voter, their stock election and one request of each purpose.
  const setup = async () => {
    const runtime = make();
    const organizer = await LocalSigner.generate({ runtime });
    const voter = await LocalSigner.generate({ runtime });
    const voterPk = await voter.getPublicKey();
    const params = await stockParams(await organizer.getPublicKey(), voterPk);
    const id = params.slice(1, 33);
    const voterId = voterIdOf(voterPk);
    const castAt = BigInt(Math.floor(Date.now() / 1000));
    const pkg = publicPackage(params, voterId, 1n, castAt);
    return {
      runtime,
      organizer,
      voter,
      params,
      id,
      voterId,
      castAt,
      pkg,
      create: createRequest(params),
      close: closeRequest(id, 1_700_000_000n),
      extend: extendRequest(id, 1_800_000_000n),
      credential: credentialRequest(id, voterId, 9n),
      ballot: ballotRequest(params, pkg),
    };
  };

  it('derives what each purpose signs from its body, and each signature verifies', async () => {
    const s = await setup();
    const electionId = bytesToHex(s.id);
    const opts = { runtime: s.runtime };
    expect(await checkSignRequest(s.create, opts)).toEqual({
      purpose: 'create-election',
      electionId,
    });
    expect(await checkSignRequest(s.close, opts)).toEqual({
      purpose: 'close-election',
      electionId,
      issuedAt: 1_700_000_000,
    });
    expect(await checkSignRequest(s.extend, opts)).toEqual({
      purpose: 'extend-tally-deadline',
      electionId,
      tallyDeadline: 1_800_000_000,
    });
    expect(await checkSignRequest(s.credential, opts)).toEqual({
      purpose: 'csp-credential',
      electionId,
      voterId: bytesToHex(s.voterId),
      weight: 9n,
    });
    expect(await checkSignRequest(s.ballot, opts)).toEqual({
      purpose: 'ballot',
      electionId,
      voterId: bytesToHex(s.voterId),
      weight: 1n,
      castAt: Number(s.castAt),
      pkgDigest: bytesToHex(s.ballot.body),
    });

    const organizerPk = await s.organizer.getPublicKey();
    const voterPk = await s.voter.getPublicKey();
    const signed: [LocalSigner, Uint8Array, SignRequest][] = [
      [s.organizer, organizerPk, s.create],
      [s.organizer, organizerPk, s.close],
      [s.organizer, organizerPk, s.extend],
      [s.organizer, organizerPk, s.credential],
      [s.voter, voterPk, s.ballot],
    ];
    for (const [signer, pk, request] of signed) {
      const sig = await signer.sign(request);
      expect(sig).toHaveLength(3309);
      await s.runtime.call('verify_signature', [pk, request.tag, request.body, sig]);
      const forged = await failure(
        s.runtime.call('verify_signature', [pk, request.tag, flip(request.body), sig])
      );
      expect(forged).toMatchObject({ name: 'SignerError', reason: 'bad_signature' });
    }
  });

  it('refuses each mismatch of the signer contract in checkSignRequest and LocalSigner.sign', async () => {
    const s = await setup();
    const other = ballotRequest(s.params, publicPackage(s.params, s.voterId, 1n, s.castAt));
    const anotherId = bytesToHex(flip(s.id, 0));
    const close = s.close;
    const ballot = s.ballot;
    const cases: [string, LocalSigner, SignRequest][] = [
      ['close: purpose', s.organizer, { ...close, purpose: 'extend-tally-deadline' }],
      ['close: tag', s.organizer, { ...close, tag: TAGS.extend }],
      ['close: body', s.organizer, { ...close, body: flip(close.body) }],
      ['close: message', s.organizer, { ...close, message: flip(close.message) }],
      ['close: election id', s.organizer, { ...close, electionId: anotherId }],
      ['ballot: purpose', s.voter, { ...ballot, purpose: 'csp-credential' } as SignRequest],
      ['ballot: tag', s.voter, { ...ballot, tag: TAGS.credential }],
      ['ballot: body', s.voter, { ...ballot, body: flip(ballot.body) }],
      ['ballot: message', s.voter, { ...ballot, message: flip(ballot.message) }],
      ['ballot: election id', s.voter, { ...ballot, electionId: anotherId }],
      ['ballot: package digest', s.voter, { ...ballot, publicPackage: other.publicPackage }],
      [
        'a ballot whose message is a valid close',
        s.voter,
        { ...close, purpose: 'ballot', publicPackage: s.pkg, paramsHex: ballot.paramsHex },
      ],
    ];
    for (const [why, signer, request] of cases) {
      const checked = await failure(checkSignRequest(request, { runtime: s.runtime }));
      expect(checked, why).toBeInstanceOf(SignerError);
      expect(checked, why).toMatchObject({ reason: 'bad_request' });
      const signed = await failure(signer.sign(request));
      expect(signed, why).toBeInstanceOf(SignerError);
      expect(signed, why).toMatchObject({ reason: 'bad_request' });
    }
    // The unmodified requests pass, with the same keys.
    expect(await s.organizer.sign(close)).toHaveLength(3309);
    expect(await s.voter.sign(ballot)).toHaveLength(3309);
    expect(await s.voter.sign(other)).toHaveLength(3309);
  });

  it('signs a create only as its organizer and a ballot only as its voter', async () => {
    const s = await setup();
    expect(await failure(s.voter.sign(s.create))).toMatchObject({
      name: 'SignerError',
      reason: 'bad_request',
      message: 'the params name another organizer key',
    });
    expect(await failure(s.organizer.sign(s.ballot))).toMatchObject({
      name: 'SignerError',
      reason: 'bad_request',
      message: 'the package is of another voter',
    });
  });

  it('refuses a malformed request before WASM, and a time a number cannot hold', async () => {
    const s = await setup();
    const call = vi.spyOn(s.runtime, 'call');
    const close = s.close as unknown as Record<string, unknown>;
    const malformed: unknown[] = [
      null,
      'close',
      { ...close, purpose: 'close' },
      { ...close, electionId: 'abc' },
      { ...close, tag: 7 },
      { ...close, body: [...s.close.body] },
      { ...close, message: undefined },
      { ...close, publicPackage: s.pkg },
      { ...s.ballot, paramsHex: 'not hex' },
      { ...s.ballot, publicPackage: undefined },
    ];
    for (const request of malformed) {
      for (const run of [
        checkSignRequest(request as SignRequest, { runtime: s.runtime }),
        s.organizer.sign(request as SignRequest),
      ]) {
        expect(await failure(run)).toMatchObject({ name: 'SignerError', reason: 'bad_request' });
      }
    }
    expect(call).not.toHaveBeenCalled();

    const far = extendRequest(s.id, 2n ** 64n - 1n);
    expect(await failure(checkSignRequest(far, { runtime: s.runtime }))).toMatchObject({
      reason: 'bad_request',
      message: 'tallyDeadline is beyond 2^53 - 1 seconds',
    });
    expect(await failure(s.organizer.sign(far))).toMatchObject({ reason: 'bad_request' });
    // Hex input in any case, with 0x, is the same election.
    const upper = { ...s.close, electionId: `0x${bytesToHex(s.id).toUpperCase()}` };
    expect(await checkSignRequest(upper, { runtime: s.runtime })).toMatchObject({
      electionId: bytesToHex(s.id),
    });
    expect(signingMessage(TAGS.close, s.close.body)).toEqual(s.close.message);
  });

  it('computes voter ids in WASM and refuses a key of another length', async () => {
    const runtime = make();
    const signer = await LocalSigner.generate({ runtime });
    const pk = await signer.getPublicKey();
    const id = bytesToHex(voterIdOf(pk));
    expect(await publicKeyToVoterId(pk, { runtime })).toBe(id);
    expect(await publicKeyToVoterId(`0X${bytesToHex(pk).toUpperCase()}`, { runtime })).toBe(id);
    for (const bad of [pk.subarray(1), 'zz', bytesToHex(pk).slice(2)]) {
      expect(await failure(publicKeyToVoterId(bad, { runtime }))).toMatchObject({
        name: 'SignerError',
        reason: 'bad_public_key',
      });
    }
  });

  it('exports a seed only from an extractable key', async () => {
    const runtime = make();
    const sealed = await LocalSigner.generate({ runtime });
    expect(sealed.extractable).toBe(false);
    expect(await failure(sealed.exportSeed())).toMatchObject({
      name: 'SignerError',
      reason: 'not_extractable',
    });
    const imported = await LocalSigner.fromSeed(new Uint8Array(32).fill(5), { runtime });
    expect(await failure(imported.exportSeed())).toMatchObject({ reason: 'not_extractable' });

    const seed = randomBytes(32);
    const expected = new Uint8Array(seed);
    const open = await LocalSigner.fromSeed(seed, { runtime, extractable: true });
    expect(await open.exportSeed()).toEqual(expected);
    const again = await LocalSigner.fromSeed(bytesToHex(expected), { runtime });
    expect(await again.getPublicKey()).toEqual(await open.getPublicKey());
    const generated = await LocalSigner.generate({ runtime, extractable: true });
    const exported = await generated.exportSeed();
    const twin = await LocalSigner.fromSeed(exported, { runtime });
    expect(exported.every(b => b === 0)).toBe(true);
    expect(await twin.getPublicKey()).toEqual(await generated.getPublicKey());
  });

  it('fromSeed wipes its array on success and on every error', async () => {
    const runtime = make();
    const seed = () => randomBytes(32);
    const zero = (bytes: Uint8Array) => bytes.every(b => b === 0);

    const ok = seed();
    const reference = await LocalSigner.fromSeed(`0x${ok.toString('hex')}`, { runtime });
    await LocalSigner.fromSeed(ok, { runtime }).then(async signer =>
      expect(await signer.getPublicKey()).toEqual(await reference.getPublicKey())
    );
    expect(zero(ok)).toBe(true);

    const short = randomBytes(31);
    expect(await failure(LocalSigner.fromSeed(short, { runtime }))).toBeInstanceOf(
      InvalidInputError
    );
    expect(zero(short)).toBe(true);

    const badOptions = seed();
    const refused = await failure(
      LocalSigner.fromSeed(badOptions, { runtime, extractable: 'yes' as unknown as boolean })
    );
    expect(refused).toBeInstanceOf(ConfigError);
    expect(zero(badOptions)).toBe(true);

    const gone = make();
    await gone.destroy();
    const late = seed();
    expect(await failure(LocalSigner.fromSeed(late, { runtime: gone }))).toMatchObject({
      name: 'WasmError',
    });
    expect(zero(late)).toBe(true);

    // A view wipes the bytes it covers, and only those.
    const backing = new Uint8Array(48).fill(0xaa);
    await LocalSigner.fromSeed(backing.subarray(8, 40), { runtime });
    expect(zero(backing.subarray(8, 40))).toBe(true);
    expect([...backing.subarray(0, 8), ...backing.subarray(40)].every(b => b === 0xaa)).toBe(true);

    const hex = ok.toString('hex').slice(2);
    const err = await failure(LocalSigner.fromSeed(hex, { runtime }));
    expect(err).toMatchObject({ name: 'InvalidInputError', reason: 'seed' });
    expect((err as Error).message).not.toContain(hex.slice(0, 16));
  });

  it.each([false, true])(
    'destroy resolves after the acknowledgement; later calls fail (inline %s)',
    async inline => {
      const workers: SpyWorker[] = [];
      const runtime = make({
        inline,
        workerFactory: role => {
          workers.push(spyWorker(REAL_WORKER, role));
          return workers[workers.length - 1];
        },
      });
      const keep = await LocalSigner.generate({ runtime });
      const signer = await LocalSigner.generate({ runtime });
      const request = closeRequest(randomBytes(32), 1n);
      await signer.sign(request);
      await signer.destroy();
      if (!inline) {
        const keys = workers.find(w => w.role === 'keys') as SpyWorker;
        const at = keys.log.lastIndexOf('call:SecretKey.destroy');
        expect(keys.log.slice(at, at + 2)).toEqual(['call:SecretKey.destroy', 'reply:result']);
      }
      for (const call of [
        () => signer.sign(request),
        () => signer.getPublicKey(),
        () => signer.exportSeed(),
      ]) {
        expect(await failure(call())).toMatchObject({ name: 'SignerError', reason: 'destroyed' });
      }
      await expect(signer.destroy()).resolves.toBeUndefined();
      // Only the other key is left in the keys instance.
      expect(await keep.sign(request)).toHaveLength(3309);
      expect(await runtime.keysCall('destroy_all', [])).toBe(1);
    }
  );

  it('ends a signer with its runtime', async () => {
    const runtime = make();
    const signer = await LocalSigner.generate({ runtime });
    await runtime.destroy();
    expect(await failure(signer.sign(closeRequest(randomBytes(32), 1n)))).toMatchObject({
      name: 'SignerError',
      reason: 'destroyed',
    });
    await expect(signer.destroy()).resolves.toBeUndefined();
  });
});
