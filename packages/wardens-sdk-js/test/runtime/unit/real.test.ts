import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Worker } from 'node:worker_threads';
import {
  HUB_ERROR_CODES,
  PROTOCOL_VERSIONS,
  SignerError,
  WasmError,
  createRuntime,
  type RuntimeOptions,
} from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { spyWorker, type SpyWorker } from '../../helpers/fakeRuntime';
import { REAL, REAL_WASM, REAL_WORKER } from '../../helpers/runtimeEnv';

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );
const LIST = `${'11'.repeat(32)} warden-1\n${'22'.repeat(32)} warden-2\n`;

describe.skipIf(!REAL)('runtime on the real WASM', () => {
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

  it.each([false, true])('passes the self test and speaks this build (inline %s)', async inline => {
    const runtime = make({ inline });
    expect(await runtime.call('self_test', [])).toBe('ok');
    const versions = JSON.parse(await runtime.call('versions', [])) as {
      protocolVersion: number;
      envelopeVersion: number;
      errorCodes: string[];
    };
    expect(versions.protocolVersion).toBe(PROTOCOL_VERSIONS.protocol);
    expect(versions.envelopeVersion).toBe(PROTOCOL_VERSIONS.envelope);
    expect(versions.errorCodes).toEqual([...HUB_ERROR_CODES]);
  });

  it('fingerprints the trusted list in WASM over its exact text', async () => {
    const runtime = make();
    expect(JSON.parse(await runtime.call('trusted_describe', [LIST]))).toEqual({
      count: 2,
      sha256: createHash('sha256').update(LIST).digest('hex'),
    });
    expect(await failure(runtime.call('trusted_describe', ['\n']))).toMatchObject({
      name: 'TrustAnchorError',
      reason: 'empty',
    });
  });

  it('keeps keys in the keys worker: export only when extractable, destroy frees', async () => {
    const runtime = make();
    const sealed = await runtime.keysCall('key_generate', [false]);
    expect(await runtime.keysCall('SecretKey.public_key', [sealed])).toHaveLength(1952);
    expect(await failure(runtime.keysCall('SecretKey.export_seed', [sealed]))).toBeInstanceOf(
      SignerError
    );
    await runtime.keysCall('SecretKey.destroy', [sealed]);
    expect(await failure(runtime.keysCall('SecretKey.public_key', [sealed]))).toBeInstanceOf(
      WasmError
    );

    const seed = new Uint8Array(32).fill(42);
    const key = await runtime.keysCall('key_from_seed', [seed, true], { transfer: [seed.buffer] });
    expect(seed.byteLength).toBe(0);
    expect(await runtime.keysCall('SecretKey.export_seed', [key])).toEqual(
      new Uint8Array(32).fill(42)
    );
  });

  it('destroy zeroizes the keys and awaits the acknowledgement before ending the worker', async () => {
    const workers: SpyWorker[] = [];
    const runtime = make({
      workerFactory: role => {
        workers.push(spyWorker(REAL_WORKER, role));
        return workers[workers.length - 1];
      },
    });
    await runtime.keysCall('key_generate', [false]);
    await runtime.destroy();
    expect(workers[0].log.slice(-4)).toEqual([
      'call:destroy_all',
      'reply:result',
      'unref',
      'terminate',
    ]);
  });

  it("decodes the hub's postcard ApiError", async () => {
    const runtime = make();
    const busy = HUB_ERROR_CODES.indexOf('Busy');
    const bytes = new Uint8Array([busy, 2, 0x68, 0x69, 0]);
    expect(JSON.parse(await runtime.call('decode_api_error', [bytes]))).toEqual({
      code: 'Busy',
      detail: 'hi',
      batchErrors: [],
    });
    expect(
      await failure(runtime.call('decode_api_error', [bytes.subarray(0, 4)], { route: '/v1/x' }))
    ).toMatchObject({ name: 'HubDecodeError', route: '/v1/x' });
  });

  it('refuses any other module, a corrupted one included, with WasmError integrity', async () => {
    const corrupted = new Uint8Array(readFileSync(REAL_WASM));
    corrupted[corrupted.length - 1] ^= 1;
    for (const wasm of [corrupted, new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0])]) {
      const err = await failure(make({ wasm }).call('versions', []));
      expect(err).toBeInstanceOf(WasmError);
      expect(err).toMatchObject({ reason: 'integrity' });
    }
  });

  it('runs a verification in its own worker and reports a hub it cannot reach', async () => {
    const runtime = make();
    const report = await runtime.verify('verify_election', [
      'http://127.0.0.1:9',
      'aa'.repeat(32),
      LIST,
      'user',
      false,
      null,
      null,
    ]);
    expect(report).toMatchObject({
      verdict: 'incomplete',
      trustListSha256: createHash('sha256').update(LIST).digest('hex'),
    });
  });
});
