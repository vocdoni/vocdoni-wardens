import {
  HubVersionError,
  NotInitializedError,
  TrustAnchorError,
  WardensSDK,
  createWasmVerifier,
  type Verifier,
} from '../../../src';
import { fakeFetch, ID_A, ID_B, info, recordingLogger } from '../../helpers/fakeHub';

const HUB = 'http://hub.test:8700';
const LIST = `${'11'.repeat(32)} warden-1\n${'22'.repeat(32)} warden-2\n`;

const hubAt = (over: Record<string, unknown> = {}) =>
  fakeFetch(url => (url.pathname.endsWith('/info') ? { body: info(over) } : { body: {} }));

describe('init()', () => {
  it('is idempotent: one /info read for any number of calls', async () => {
    const { fetchImpl, urls } = hubAt();
    const sdk = new WardensSDK({ hubUrl: HUB, fetch: fetchImpl, trustedWardens: LIST });
    expect(sdk.isInitialized()).toBe(false);
    expect(sdk.trust).toBeNull();
    const first = sdk.init();
    expect(sdk.init()).toBe(first);
    await Promise.all([first, sdk.init(), sdk.init()]);
    await sdk.init();
    expect(urls).toEqual([`${HUB}/explorer/v1/info`]);
    expect(sdk.isInitialized()).toBe(true);
    expect(sdk.hubInfo).toMatchObject({ protocolVersion: 10, envelopeVersion: 2 });
    expect(sdk.trust).toEqual({ source: 'user', count: 2, sha256: null });
  });

  it('refuses a hub on other protocol versions, unless verifyHub is false', async () => {
    for (const over of [{ protocolVersion: 9 }, { envelopeVersion: 3 }]) {
      const sdk = new WardensSDK({ hubUrl: HUB, fetch: hubAt(over).fetchImpl });
      const err = await sdk.init().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(HubVersionError);
      expect(err).toMatchObject({
        expected: WardensSDK.protocol,
        got: { protocol: info(over).protocolVersion, envelope: info(over).envelopeVersion },
      });
      expect(sdk.isInitialized()).toBe(false);
    }
    const lax = new WardensSDK({
      hubUrl: HUB,
      fetch: hubAt({ protocolVersion: 9 }).fetchImpl,
      verifyHub: false,
    });
    await expect(lax.init()).resolves.toBeUndefined();
    expect(WardensSDK.protocol).toMatchObject({ protocol: 10, envelope: 2 });
  });

  it('checks the list syntax, with no fallback, and may be retried after a failure', async () => {
    const { fetchImpl, urls } = hubAt();
    const empty = new WardensSDK({ hubUrl: HUB, fetch: fetchImpl, trustedWardens: '# none\n' });
    await expect(empty.init()).rejects.toMatchObject({ reason: 'empty' });
    expect(urls).toEqual([]);

    let down = true;
    const flaky = fakeFetch(() => (down ? { status: 502, text: 'down' } : { body: info() }));
    const sdk = new WardensSDK({ hubUrl: HUB, fetch: flaky.fetchImpl });
    await expect(sdk.init()).rejects.toMatchObject({ code: 'HUB_HTTP' });
    down = false;
    await expect(sdk.init()).resolves.toBeUndefined();
    expect(sdk.isInitialized()).toBe(true);
  });

  it('loads no WASM and starts no verifier', async () => {
    const loader = vi.fn(() => Promise.reject(new Error('must not load')));
    const sdk = new WardensSDK({
      hubUrl: HUB,
      fetch: hubAt().fetchImpl,
      trustedWardens: LIST,
      verifier: createWasmVerifier(loader),
    });
    await sdk.init();
    expect(loader).not.toHaveBeenCalled();
  });

  it('refuses every method but api.* before init()', async () => {
    const sdk = new WardensSDK({ hubUrl: HUB, fetch: hubAt().fetchImpl, trustedWardens: LIST });
    await expect(sdk.verifyElection(ID_A)).rejects.toBeInstanceOf(NotInitializedError);
    await expect(
      sdk.checkReceipt({ electionId: ID_A, pkgDigest: ID_B, paramsHex: 'aa' })
    ).rejects.toBeInstanceOf(NotInitializedError);
    expect(() => sdk.hubInfo).toThrow(NotInitializedError);
    await expect(sdk.api.info()).resolves.toMatchObject({ hubSchemaVersion: 16 });
    // The anchor rule comes after init: without a list the run still needs init first.
    const bare = new WardensSDK({ hubUrl: HUB, fetch: hubAt().fetchImpl });
    await expect(bare.verifyElection(ID_A)).rejects.toBeInstanceOf(NotInitializedError);
    await bare.init();
    await expect(bare.verifyElection(ID_A)).rejects.toBeInstanceOf(TrustAnchorError);
  });

  it('destroy() leaves a verifier it was given alone', async () => {
    const dispose = vi.fn();
    const verifier: Verifier = {
      verifyElection: () => Promise.reject(new Error('unused')),
      checkReceipt: () => Promise.reject(new Error('unused')),
      dispose,
    };
    const sdk = new WardensSDK({ hubUrl: HUB, fetch: hubAt().fetchImpl, verifier });
    await sdk.destroy();
    expect(dispose).not.toHaveBeenCalled();
  });

  it('logs the versions it checked, not the list', async () => {
    const { logger, text } = recordingLogger();
    const sdk = new WardensSDK({
      hubUrl: HUB,
      fetch: hubAt().fetchImpl,
      trustedWardens: LIST,
      logger,
    });
    await sdk.init();
    expect(text()).toContain('hub checked');
    expect(text()).not.toContain('warden-1');
    expect(text()).not.toContain('11'.repeat(32));
  });
});
