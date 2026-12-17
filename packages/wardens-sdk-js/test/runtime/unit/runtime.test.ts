import {
  ConfigError,
  HubDecodeError,
  InvalidInputError,
  SignerError,
  TrustAnchorError,
  WasmError,
  createRuntime,
} from '../../../src';
import type { OpName } from '../../../src/runtime/ops';
import type { Runtime } from '../../../src/runtime/runtime';
import {
  fakeRuntime,
  liveFakeKeys,
  gate,
  spyWorker,
  type SpyWorker,
} from '../../helpers/fakeRuntime';
import { FAKE_WORKER } from '../../helpers/runtimeEnv';

const VERIFY_ARGS = (hub: string) =>
  [hub, 'id', 'list', 'user', false, null, null] as [
    string,
    string,
    string,
    string,
    boolean,
    null,
    null,
  ];

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

let runtimes: Runtime[] = [];
const make = (...args: Parameters<typeof fakeRuntime>) => {
  const runtime = fakeRuntime(...args);
  runtimes.push(runtime);
  return runtime;
};

afterEach(async () => {
  await Promise.all(runtimes.map(r => r.destroy()));
  runtimes = [];
});

describe('runtime in worker mode', () => {
  it('runs each role in its own worker from one module, loaded and checked once', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    const loads = vi.spyOn(runtime, 'loadModule');
    const [versions, key] = await Promise.all([
      runtime.call('versions', []),
      runtime.keysCall('key_generate', [false]),
    ]);
    expect(JSON.parse(versions)).toMatchObject({ fake: true, started: true });
    expect(key).toMatchObject({ type: 'SecretKey' });
    expect(await runtime.keysCall('SecretKey.public_key', [key])).toHaveLength(1952);
    await runtime.call('self_test', []);
    expect(spawned.map(w => w.role)).toEqual(['work', 'keys']);
    expect(loads).toHaveBeenCalledTimes(2);
    expect(await runtime.loadModule()).toBe(await runtime.loadModule());
  });

  it("maps an export's plain-object error to its SDK class", async () => {
    const runtime = make();
    const empty = await failure(runtime.call('trusted_parse', ['  ']));
    expect(empty).toBeInstanceOf(TrustAnchorError);
    expect(empty).toMatchObject({ reason: 'empty', message: 'no warden is listed' });

    const seed = await failure(runtime.keysCall('key_from_seed', [new Uint8Array(3), false]));
    expect(seed).toBeInstanceOf(InvalidInputError);
    expect(seed).toMatchObject({ reason: 'seed' });

    const key = await runtime.keysCall('key_generate', [false]);
    const sealed = await failure(runtime.keysCall('SecretKey.export_seed', [key]));
    expect(sealed).toBeInstanceOf(SignerError);
    expect(sealed).toMatchObject({ reason: 'not_extractable' });

    const bytes = new TextEncoder().encode('not an ApiError');
    const decode = await failure(runtime.call('decode_api_error', [bytes], { route: '/v1/x' }));
    expect(decode).toBeInstanceOf(HubDecodeError);
    expect(decode).toMatchObject({ route: '/v1/x' });

    const internal = await failure(
      runtime.verify('verify_election_bytes', [
        new Uint8Array(),
        'id',
        'l',
        'user',
        false,
        null,
        null,
      ])
    );
    expect(internal).toBeInstanceOf(WasmError);
    expect(internal).toMatchObject({ reason: 'worker' });
  });

  it('maps a trap to WasmError trap, discards the worker and starts another', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    const pk = new Uint8Array(1952).fill(0xff);
    const trap = await failure(runtime.call('voter_id', [pk]));
    expect(trap).toBeInstanceOf(WasmError);
    expect(trap).toMatchObject({ reason: 'trap' });
    expect(spawned[0].log).toContain('terminate');
    expect(await runtime.call('voter_id', [new Uint8Array(1952)])).toBe('ab'.repeat(32));
    expect(spawned).toHaveLength(2);
  });

  it('rejects the calls of a worker that dies with WasmError worker, then recreates it', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    const key = await runtime.keysCall('key_generate', [false]);
    const dead = await failure(runtime.call('voter_id', [new Uint8Array(1952).fill(0xfe)]));
    expect(dead).toBeInstanceOf(WasmError);
    expect(dead).toMatchObject({ reason: 'worker' });
    expect(JSON.parse(await runtime.call('versions', []))).toMatchObject({ fake: true });
    expect(spawned.map(w => w.role)).toEqual(['keys', 'work', 'work']);
    // The keys worker is another instance: its key is untouched.
    expect(await runtime.keysCall('SecretKey.public_key', [key])).toHaveLength(1952);
  });

  it('never parses untrusted bytes in the keys worker, and refuses unknown ops', async () => {
    const runtime = make();
    const refused = await failure(runtime.keysCall('decode_api_error', [new Uint8Array([123])]));
    expect(refused).toBeInstanceOf(WasmError);
    expect((refused as Error).message).toMatch(/not served by a keys instance/);
    const keyInWork = await failure(runtime.call('key_generate', [false]));
    expect((keyInWork as Error).message).toMatch(/not served by a work instance/);
    const unknown = await failure(runtime.call('no_such_op' as OpName, [] as never));
    expect((unknown as Error).message).toMatch(/unknown op/);
  });

  it('references a worker only while a call is pending', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    await runtime.call('versions', []);
    await Promise.all([runtime.call('versions', []), runtime.call('self_test', [])]);
    // The first call is posted before the start is acknowledged: no unref in between.
    expect(spawned[0].log).toEqual([
      'ref',
      'init',
      'call:versions',
      'reply:ready',
      'reply:result',
      'unref',
      'ref',
      'call:versions',
      'call:self_test',
      'reply:result',
      'reply:result',
      'unref',
    ]);
  });

  it('moves result bytes and transferred arguments instead of copying them', async () => {
    const runtime = make();
    const seed = new Uint8Array(32).fill(5);
    const key = await runtime.keysCall('key_from_seed', [seed, false], {
      transfer: [seed.buffer],
    });
    expect(seed.byteLength).toBe(0);
    const pk = await runtime.keysCall('SecretKey.public_key', [key]);
    expect(pk).toBeInstanceOf(Uint8Array);
    expect(pk.byteLength).toBe(1952);
  });

  it('frees a handle once: a freed or foreign handle is refused', async () => {
    const runtime = make();
    const set = await runtime.call('trusted_parse', ['aa warden']);
    expect(JSON.parse(await runtime.call('TrustedSet.describe', [set]))).toMatchObject({
      count: 1,
    });
    await runtime.call('free', [set]);
    for (const stale of [set, { handle: 'g9.1', type: 'TrustedSet' as const }]) {
      const err = await failure(runtime.call('TrustedSet.describe', [stale]));
      expect((err as Error).message).toMatch(/stale handle/);
    }
    const key = await runtime.keysCall('key_generate', [false]);
    const wrong = await failure(runtime.keysCall('SecretKey.public_key', [set as never]));
    expect((wrong as Error).message).toMatch(/stale handle/);
    await runtime.keysCall('SecretKey.destroy', [key]);
    const destroyed = await failure(runtime.keysCall('SecretKey.public_key', [key]));
    expect((destroyed as Error).message).toMatch(/stale handle/);
  });

  it('runs each verification in a worker of its own, with progress in order', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    const seen: number[] = [];
    const onProgress = (p: unknown) => {
      seen.push((p as { batchesDone: number }).batchesDone);
      if (seen.length === 3) throw new Error('a broken progress callback');
    };
    const report = await runtime.verify('verify_election', VERIFY_ARGS('http://fake/?sleep=20'), {
      onProgress,
    });
    expect(report).toMatchObject({ verdict: 'verified' });
    expect(seen).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    await runtime.verify('check_receipt', ['http://fake/', 'id', 'dd', 'list', 'user', 'pp']);
    expect(spawned.map(w => w.role)).toEqual(['verify', 'verify']);
    expect(spawned.every(w => w.log.includes('terminate'))).toBe(true);
  });

  it('ends a cancelled verification at once by terminating its worker', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    const controller = new AbortController();
    const started = Date.now();
    const run = runtime.verify('verify_election', VERIFY_ARGS('http://fake/?sleep=5000'), {
      signal: controller.signal,
      onProgress: () => controller.abort(new Error('stop')),
    });
    await expect(run).rejects.toThrow('stop');
    expect(Date.now() - started).toBeLessThan(2000);
    expect(spawned[0].log).toContain('terminate');
  });

  it('uses workerFactory, and reports a worker that cannot start as WasmError load', async () => {
    const roles: string[] = [];
    const runtime = make({
      workerFactory: role => {
        roles.push(role);
        return spyWorker(FAKE_WORKER, role);
      },
    });
    await runtime.keysCall('versions', []);
    expect(roles).toEqual(['keys']);

    const throwing = make({
      workerFactory: () => {
        throw new Error('Worker is not defined');
      },
    });
    expect(await failure(throwing.call('versions', []))).toMatchObject({ reason: 'load' });

    const missing = make({ workerFactory: () => spyWorker('/nonexistent/worker.mjs') });
    expect(await failure(missing.call('versions', []))).toMatchObject({ reason: 'load' });

    const shapeless = make({ workerFactory: () => ({}) as never });
    expect(await failure(shapeless.call('versions', []))).toBeInstanceOf(WasmError);
  });

  it('destroy zeroizes the keys, awaits the acknowledgement, then ends every worker', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({}, spawned);
    await runtime.keysCall('key_generate', [false]);
    await runtime.keysCall('key_generate', [true]);
    await runtime.call('versions', []);
    const started = gate();
    const pending = failure(
      runtime.verify('verify_election', VERIFY_ARGS('http://fake/?sleep=5000'), {
        onProgress: () => started.open(),
      })
    );
    await started.opened;

    await Promise.all([runtime.destroy(), runtime.destroy()]);
    const keys = spawned.find(w => w.role === 'keys') as SpyWorker;
    expect(keys.log.slice(-4)).toEqual(['call:destroy_all', 'reply:result', 'unref', 'terminate']);
    expect(spawned.every(w => w.log.includes('terminate'))).toBe(true);
    expect(await pending).toMatchObject({ reason: 'worker' });
    expect(await failure(runtime.keysCall('versions', []))).toBeInstanceOf(WasmError);
    expect(() => runtime.openWork()).toThrow(WasmError);
  });
});

describe('runtime in inline mode', () => {
  it('serves every role from one in-process instance and starts no worker', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = make({ inline: true }, spawned);
    const key = await runtime.keysCall('key_generate', [false]);
    expect(await runtime.call('decode_api_error', [new TextEncoder().encode('{}')])).toBe('{}');
    expect(await runtime.keysCall('SecretKey.public_key', [key])).toHaveLength(1952);
    const report = await runtime.verify('verify_election', VERIFY_ARGS('http://fake/'));
    expect(report).toMatchObject({ verdict: 'verified' });
    expect(spawned).toEqual([]);
  });

  it('zeroizes its keys on destroy', async () => {
    const runtime = make({ inline: true });
    const before = await liveFakeKeys(runtime);
    await runtime.keysCall('key_generate', [false]);
    expect(await liveFakeKeys(runtime)).toBe(before + 1);
    const witness = make({ inline: true });
    await runtime.destroy();
    expect(await liveFakeKeys(witness)).toBe(before);
  });

  it('ends after a trap: later calls fail too', async () => {
    const runtime = make({ inline: true });
    const trap = await failure(runtime.call('trusted_parse', ['trap']));
    expect(trap).toMatchObject({ reason: 'trap' });
    expect(await failure(runtime.call('versions', []))).toBeInstanceOf(WasmError);
  });

  it('rejects a cancelled verification at once; the run itself cannot be stopped', async () => {
    const runtime = make({ inline: true });
    const controller = new AbortController();
    const started = gate();
    const run = runtime.verify('verify_election', VERIFY_ARGS('http://fake/?sleep=300'), {
      signal: controller.signal,
      onProgress: () => started.open(),
    });
    await started.opened;
    controller.abort(new Error('stop'));
    await expect(run).rejects.toThrow('stop');
    expect(JSON.parse(await runtime.call('versions', []))).toMatchObject({ fake: true });
  });
});

describe('createRuntime', () => {
  it('refuses invalid options with ConfigError', () => {
    expect(() => createRuntime({ inline: 'yes' as never })).toThrow(ConfigError);
    expect(() => createRuntime({ wasm: 3 as never })).toThrow(ConfigError);
    expect(() => createRuntime({ workerFactory: 'x' as never })).toThrow(ConfigError);
    expect(() => createRuntime(null as never)).toThrow(ConfigError);
  });
});
