import { randomBytes } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import {
  ConfigError,
  LocalSigner,
  SignerError,
  WardensSDK,
  createRuntime,
  type RuntimeOptions,
  type SignRequest,
  type WardensSigner,
} from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { bytesToHex } from '../../../src/utils/hex';
import { fakeFetch, info } from '../../helpers/fakeHub';
import { gate, tick } from '../../helpers/fakeRuntime';
import { REAL, REAL_WASM, REAL_WORKER } from '../../helpers/runtimeEnv';
import { closeRequest } from '../../helpers/signRequests';

const HUB = 'http://hub.test:8700';
const hubFetch = () => fakeFetch(() => ({ body: info() })).fetchImpl;
const LIST = [1, 2].map(i => `${bytesToHex(randomBytes(32))} warden-${i}`).join('\n');

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

/** An external signer: a fixed public key, a scripted signature. */
const double = (publicKey: unknown = new Uint8Array(1952)): WardensSigner => ({
  algorithm: 'ML-DSA-65',
  getPublicKey: () => Promise.resolve(publicKey as Uint8Array),
  sign: () => Promise.resolve(new Uint8Array(3309)),
});

describe('the configured signer', () => {
  it('must be an ML-DSA-65 WardensSigner', () => {
    const bad: unknown[] = [
      {},
      'signer',
      { ...double(), algorithm: 'ML-DSA-44' },
      { ...double(), sign: undefined },
      { ...double(), getPublicKey: 'pk' },
    ];
    for (const signer of bad) {
      expect(
        () => new WardensSDK({ hubUrl: HUB, signer: signer as WardensSigner }),
        JSON.stringify(signer)
      ).toThrow(ConfigError);
    }
    expect(() => new WardensSDK({ hubUrl: HUB, signer: double() })).not.toThrow();
  });

  it('gives init() a public key of 1,952 bytes', async () => {
    await new WardensSDK({ hubUrl: HUB, fetch: hubFetch(), signer: double() }).init();
    for (const publicKey of [new Uint8Array(1951), [...new Uint8Array(1952)], null]) {
      const sdk = new WardensSDK({ hubUrl: HUB, fetch: hubFetch(), signer: double(publicKey) });
      expect(await failure(sdk.init())).toMatchObject({
        name: 'SignerError',
        reason: 'bad_public_key',
      });
      expect(sdk.isInitialized()).toBe(false);
    }
    const broken: WardensSigner = {
      ...double(),
      getPublicKey: () => Promise.reject(new Error('device unplugged')),
    };
    const err = await failure(
      new WardensSDK({ hubUrl: HUB, fetch: hubFetch(), signer: broken }).init()
    );
    expect(err).toBeInstanceOf(SignerError);
    expect(err).toMatchObject({ reason: 'rejected', cause: new Error('device unplugged') });
    const own = new SignerError('destroyed', 'the key was destroyed');
    const destroyed: WardensSigner = { ...double(), getPublicKey: () => Promise.reject(own) };
    expect(
      await failure(new WardensSDK({ hubUrl: HUB, fetch: hubFetch(), signer: destroyed }).init())
    ).toBe(own);
  });
});

describe.skipIf(!REAL)('signer ownership on the real WASM', () => {
  let runtimes: Runtime[] = [];
  const realOptions = (): RuntimeOptions => ({
    wasm: REAL_WASM,
    workerFactory: () => new Worker(REAL_WORKER),
  });
  const make = () => {
    const runtime = createRuntime(realOptions()) as Runtime;
    runtimes.push(runtime);
    return runtime;
  };

  afterEach(async () => {
    await Promise.all(runtimes.map(r => r.destroy()));
    runtimes = [];
  });

  const request = () => closeRequest(randomBytes(32), 1_700_000_000n);

  it('sdk.destroy() leaves a passed signer usable, on a shared or an owned runtime', async () => {
    const runtime = make();
    const signer = await LocalSigner.generate({ runtime });
    const shared = new WardensSDK({ hubUrl: HUB, fetch: hubFetch(), signer, runtime });
    const owning = new WardensSDK({
      hubUrl: HUB,
      fetch: hubFetch(),
      signer,
      runtime: realOptions(),
    });
    for (const sdk of [shared, owning]) {
      await sdk.init();
      await sdk.work().operation(lease => lease.call('self_test', []));
    }
    const owned = owning.runtime();
    await shared.destroy();
    await owning.destroy();
    expect(owned.destroyed).toBe(true);
    expect(runtime.destroyed).toBe(false);
    expect(await signer.sign(request())).toHaveLength(3309);
    expect(await signer.getPublicKey()).toHaveLength(1952);
  });

  it('a paused external signer survives another operation completing and one cancelled', async () => {
    const runtime = make();
    const inner = await LocalSigner.generate({ runtime });
    const publicKey = await inner.getPublicKey();
    const paused = gate();
    const external: WardensSigner = {
      algorithm: 'ML-DSA-65',
      getPublicKey: () => inner.getPublicKey(),
      sign: async (req: SignRequest) => {
        await paused.opened;
        return inner.sign(req);
      },
    };
    const mine = new WardensSDK({ hubUrl: HUB, signer: external, runtime });
    const other = new WardensSDK({ hubUrl: HUB, runtime });
    const third = new WardensSDK({ hubUrl: HUB, runtime });
    const req = request();

    let signing = false;
    const first = mine.work().operation(async lease => {
      const set = await lease.call('trusted_parse', [LIST]);
      signing = true;
      const sig = await external.sign(req);
      await lease.call('verify_signature', [publicKey, req.tag, req.body, sig]);
      return JSON.parse(await lease.call('TrustedSet.describe', [set])) as { count: number };
    });
    const queued = new AbortController();
    const behind = mine.work().operation(() => Promise.resolve('ran'), { signal: queued.signal });
    const running = new AbortController();
    const cancelled = third.work().operation(
      async lease => {
        await lease.call('trusted_parse', [LIST]);
        await new Promise(() => undefined);
      },
      { signal: running.signal }
    );
    while (!signing) await tick(5);

    const done = await other.work().operation(lease => lease.call('trusted_describe', [LIST]));
    expect(JSON.parse(done)).toMatchObject({ count: 2 });
    await tick(20);
    running.abort(new Error('cancel the running one'));
    queued.abort(new Error('cancel the queued one'));
    await expect(cancelled).rejects.toThrow('cancel the running one');
    await expect(behind).rejects.toThrow('cancel the queued one');

    paused.open();
    await expect(first).resolves.toMatchObject({ count: 2 });
    expect(await inner.sign(req)).toHaveLength(3309);
    await Promise.all([mine.destroy(), other.destroy(), third.destroy()]);
  });
});
