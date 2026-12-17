import { createHash } from 'node:crypto';
import {
  ConfigError,
  HubApiError,
  HubHttpError,
  WardensSDK,
  WasmError,
  type WardensRuntime,
} from '../../../src';
import type { Runtime } from '../../../src/runtime/runtime';
import { fakeFetch, ID_A, ID_B, info, pagination, summary } from '../../helpers/fakeHub';
import { fakeRuntime, gate, tick } from '../../helpers/fakeRuntime';
import { FAKE_WASM, REAL, REAL_WASM } from '../../helpers/runtimeEnv';

const HUB = 'http://hub.test:8700';
const LIST = `${'11'.repeat(32)} warden-1\n${'22'.repeat(32)} warden-2\n`;
const LIST_SHA = createHash('sha256').update(LIST).digest('hex');
const PARAMS = 'c0ffee';

const hub = () =>
  fakeFetch(url =>
    url.pathname.endsWith('/info')
      ? { body: info() }
      : url.pathname.endsWith('/ballots')
        ? { body: { ballots: [], pagination: pagination(0) } }
        : url.pathname.startsWith('/v1/')
          ? { status: 503, text: url.searchParams.get('body') ?? '' }
          : { body: summary({ params: { maxValue: '1' } }) }
  );

let runtimes: Runtime[] = [];
const shared = () => {
  const runtime = fakeRuntime();
  runtimes.push(runtime);
  return runtime;
};

afterEach(async () => {
  await Promise.all(runtimes.map(r => r.destroy()));
  runtimes = [];
});

const sdkOn = async (runtime: WardensRuntime, hubUrl = HUB) => {
  const sdk = new WardensSDK({
    hubUrl,
    fetch: hub().fetchImpl,
    trustedWardens: LIST,
    runtime,
  });
  await sdk.init();
  return sdk;
};

describe('the SDK on a runtime', () => {
  it('loads no WASM in init(), and fills trust.sha256 from WASM on the first check', async () => {
    const runtime = shared();
    const loads = vi.spyOn(runtime, 'loadModule');
    const sdk = await sdkOn(runtime);
    expect(loads).not.toHaveBeenCalled();
    expect(sdk.trust).toEqual({ source: 'user', count: 2, sha256: null });

    const report = await sdk.verifyElection(ID_A);
    expect(report).toMatchObject({ verdict: 'verified', trustSource: 'user' });
    expect(sdk.trust).toEqual({ source: 'user', count: 2, sha256: LIST_SHA });
  });

  it('pins the params of a full receipt, and passes none for a bare digest', async () => {
    const sdk = await sdkOn(shared());
    const receipt = { electionId: ID_A, pkgDigest: ID_B, paramsHex: PARAMS };
    // The fake verifier reports the SHA-256 of the pinned params as paramsDigest.
    const pinned = createHash('sha256').update(PARAMS).digest('hex');
    expect(await sdk.verifyElection(ID_A, { receipt })).toMatchObject({
      paramsDigest: pinned,
      receipt: { pkgDigest: ID_B, pinned: true },
    });
    expect(await sdk.verifyElection(ID_A, { receipt: ID_B })).toMatchObject({
      paramsDigest: null,
      receipt: { pkgDigest: ID_B, pinned: false },
    });
    expect(await sdk.checkReceipt(receipt)).toMatchObject({
      checkKind: 'light',
      paramsDigest: pinned,
    });
    // A receipt of another election is refused before any run.
    await expect(
      sdk.verifyElection(ID_B, { receipt: { ...receipt, electionId: ID_B.replace('b', 'c') } })
    ).rejects.toMatchObject({ name: 'ReceiptError', reason: 'receipt' });
  });

  it('runs a self-consistency check with no list text and no fingerprint', async () => {
    const sdk = new WardensSDK({ hubUrl: HUB, fetch: hub().fetchImpl, runtime: shared() });
    await sdk.init();
    const report = await sdk.verifyElection(ID_A, { selfConsistency: true });
    expect(report).toMatchObject({ trustSource: 'hub', trustListSha256: null });
  });

  it('reports a trap as incomplete and an abort as cancelled', async () => {
    const sdk = await sdkOn(shared(), 'http://trap.test:8700');
    expect(await sdk.verifyElection(ID_A)).toMatchObject({
      verdict: 'incomplete',
      error: 'the verifier trapped',
      trustListSha256: LIST_SHA,
    });
    const controller = new AbortController();
    const run = sdk.verifyElection(ID_A, { signal: controller.signal });
    await tick(5);
    controller.abort();
    expect(await run).toMatchObject({ verdict: 'cancelled' });
  });

  it("decodes the hub's ApiError in WASM for its postcard transport", async () => {
    const sdk = await sdkOn(shared());
    const busy = JSON.stringify({ code: 'Busy', detail: 'slow down', batchErrors: [] });
    const err = await sdk.transport
      .post(`/v1/elections?body=${encodeURIComponent(busy)}`, new Uint8Array([1]))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HubApiError);
    expect(err).toMatchObject({ hubCode: 'Busy', detail: 'slow down', retryable: true });
    const plain = await sdk.transport
      .post('/v1/elections?body=proxy', new Uint8Array([1]))
      .catch((e: unknown) => e);
    expect(plain).toBeInstanceOf(HubHttpError);
  });
});

describe('ownership', () => {
  it('never destroys a runtime it was given', async () => {
    const runtime = shared();
    const sdk = await sdkOn(runtime);
    const work = sdk.work();
    await work.operation(lease => lease.call('versions', []));
    await sdk.destroy();
    expect(runtime.destroyed).toBe(false);
    expect(await runtime.keysCall('self_test', [])).toBe('ok');
    expect(() => sdk.work()).toThrow(WasmError);
    await expect(work.operation(() => Promise.resolve(1))).rejects.toBeInstanceOf(WasmError);
  });

  it('ends its running operation on destroy', async () => {
    const sdk = await sdkOn(shared());
    const signer = gate();
    const reached = gate();
    let after: unknown;
    const op = sdk.work().operation(async lease => {
      await lease.call('versions', []);
      reached.open();
      await signer.opened;
      after = await lease.call('versions', []).catch((e: unknown) => e);
    });
    await reached.opened;
    await sdk.destroy();
    signer.open();
    await op;
    expect(after).toBeInstanceOf(WasmError);
  });

  it('destroys the runtime it created from options, and only that one', async () => {
    const sdk = new WardensSDK({ hubUrl: HUB, runtime: { wasm: FAKE_WASM } });
    const own = sdk.runtime();
    expect(sdk.runtime()).toBe(own);
    const other = new WardensSDK({ hubUrl: HUB, runtime: { wasm: FAKE_WASM } });
    expect(other.runtime()).not.toBe(own);
    await sdk.destroy();
    expect(own.destroyed).toBe(true);
    expect(other.runtime().destroyed).toBe(false);
    await other.destroy();
  });

  it('shares the default runtime between SDKs given none', () => {
    const a = new WardensSDK({ hubUrl: HUB });
    const b = new WardensSDK({ hubUrl: HUB });
    expect(a.runtime()).toBe(b.runtime());
  });

  it('refuses a runtime it did not create and invalid runtime options', () => {
    const foreign = { destroy: () => Promise.resolve() };
    expect(() => new WardensSDK({ hubUrl: HUB, runtime: foreign })).toThrow(ConfigError);
    expect(() => new WardensSDK({ hubUrl: HUB, runtime: { inline: 1 as never } })).toThrow(
      ConfigError
    );
  });
});

describe.skipIf(!REAL)('the SDK on the real WASM', () => {
  it('fingerprints the list and runs the verifier in a worker of its own', async () => {
    const sdk = new WardensSDK({
      hubUrl: 'http://127.0.0.1:9',
      fetch: hub().fetchImpl,
      trustedWardens: LIST,
      runtime: { inline: true, wasm: REAL_WASM },
    });
    await sdk.init();
    const report = await sdk.verifyElection(ID_A);
    expect(report).toMatchObject({ verdict: 'incomplete', trustListSha256: LIST_SHA });
    expect(sdk.trust?.sha256).toBe(LIST_SHA);
    await sdk.destroy();
  });
});
