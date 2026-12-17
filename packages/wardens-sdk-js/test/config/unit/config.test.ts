import {
  ConfigError,
  DEFAULT_RETRY,
  DEFAULT_TIMEOUTS,
  InvalidInputError,
  WardensSDK,
  type WardensSDKConfig,
} from '../../../src';
import { readClock, resolveConfig } from '../../../src/config';
import { fakeFetch, info } from '../../helpers/fakeHub';

const HUB = 'http://hub.test:8700';
const LIST = `${'11'.repeat(32)} warden-1\n`;

describe('configuration', () => {
  it('applies the defaults and exposes them without functions or list text', () => {
    const sdk = new WardensSDK({
      hubUrl: `${HUB}/`,
      trustedWardens: LIST,
      fetch: fakeFetch(() => ({})).fetchImpl,
    });
    expect(sdk.settings).toEqual({
      hubUrl: HUB,
      trustedWardens: true,
      trustSource: 'user',
      timeouts: { ...DEFAULT_TIMEOUTS },
      retry: { ...DEFAULT_RETRY },
      verifyHub: true,
    });
    expect(DEFAULT_TIMEOUTS).toEqual({ requestMs: 60_000, submitMs: 120_000 });
    expect(DEFAULT_RETRY).toEqual({ attempts: 16, backoffMs: 250 });
    expect(JSON.stringify(sdk.settings)).not.toContain('warden-1');
    sdk.settings.timeouts.requestMs = 1;
    expect(sdk.settings.timeouts.requestMs).toBe(60_000);

    const custom = resolveConfig({
      hubUrl: HUB,
      trustedWardens: LIST,
      trustSource: 'config',
      timeouts: { submitMs: 300_000 },
      retry: { attempts: 1, backoffMs: 0 },
      verifyHub: false,
    });
    expect(custom.settings).toMatchObject({
      trustSource: 'config',
      timeouts: { requestMs: 60_000, submitMs: 300_000 },
      retry: { attempts: 1, backoffMs: 0 },
      verifyHub: false,
    });
  });

  it('refuses an invalid configuration with ConfigError', () => {
    const bad: unknown[] = [
      undefined,
      {},
      { hubUrl: 'hub.test' },
      { hubUrl: HUB, trustedWardens: 42 },
      { hubUrl: HUB, trustSource: 'config' },
      { hubUrl: HUB, trustedWardens: LIST, trustSource: 'hub' },
      { hubUrl: HUB, trustedWardens: LIST, trustSource: 'operator' },
      { hubUrl: HUB, fetch: 'fetch' },
      { hubUrl: HUB, clock: 1 },
      { hubUrl: HUB, verifyHub: 'yes' },
      { hubUrl: HUB, logger: { debug: () => undefined } },
      { hubUrl: HUB, timeouts: 5 },
      { hubUrl: HUB, timeouts: { requestMs: 0 } },
      { hubUrl: HUB, timeouts: { submitMs: 1.5 } },
      { hubUrl: HUB, timeouts: { requestMs: Number.POSITIVE_INFINITY } },
      { hubUrl: HUB, retry: { attempts: 0 } },
      { hubUrl: HUB, retry: { backoffMs: -1 } },
      { hubUrl: HUB, retry: { attempts: 2 ** 53 } },
    ];
    for (const config of bad) {
      expect(() => new WardensSDK(config as WardensSDKConfig)).toThrow(ConfigError);
    }
  });

  it('calls a given fetch on the global object, as a browser fetch requires', async () => {
    const seen: unknown[] = [];
    const fetchImpl = function (this: unknown) {
      seen.push(this);
      return Promise.resolve(new Response(JSON.stringify(info())));
    } as unknown as typeof fetch;
    await new WardensSDK({ hubUrl: HUB, fetch: fetchImpl }).api.info();
    expect(seen).toEqual([globalThis]);
  });

  it('reads the clock through the integer boundary', () => {
    expect(readClock(() => 1_781_000_000)).toBe(1_781_000_000);
    for (const broken of [
      () => -1,
      () => 1.5,
      () => Number.NaN,
      () => 2 ** 53,
      () => '1781000000' as unknown as number,
      () => {
        throw new Error('no clock');
      },
    ]) {
      expect(() => readClock(broken)).toThrow(InvalidInputError);
    }
    const now = Math.floor(Date.now() / 1000);
    expect(Math.abs(readClock(resolveConfig({ hubUrl: HUB }).clock) - now)).toBeLessThanOrEqual(1);
  });
});
