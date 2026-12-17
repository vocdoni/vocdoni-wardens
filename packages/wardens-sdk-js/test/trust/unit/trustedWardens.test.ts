import { createHash, randomBytes } from 'node:crypto';
import {
  ConfigError,
  TrustAnchorError,
  WardensSDK,
  createRuntime,
  describeTrustedWardens,
  parseTrustedWardens,
} from '../../../src';
import { sha256, sha256Hex } from '../../../src/runtime/sha256';
import { fakeFetch, info } from '../../helpers/fakeHub';
import { fakeRuntime, type SpyWorker } from '../../helpers/fakeRuntime';
import { REAL, REAL_WASM } from '../../helpers/runtimeEnv';

const PK1 = '11'.repeat(32);
const PK2 = 'Ab'.repeat(32);

describe('sha256', () => {
  it('matches the known vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  it('matches node:crypto across block boundaries', () => {
    for (const length of [1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1000, 70_000]) {
      const data = randomBytes(length);
      const want = createHash('sha256').update(data).digest('hex');
      expect(Buffer.from(sha256(data)).toString('hex')).toBe(want);
    }
  });
});

describe('trusted-wardens list', () => {
  it('parses the README format: comments, blank lines, names with spaces, CRLF', () => {
    const text = `# wardens of the test network\r\n${PK1} warden one\r\n\r\n  ${PK2}\tw2  \n${'c'.repeat(64)}\n`;
    expect(parseTrustedWardens(text)).toEqual([
      { slhPk: PK1, displayName: 'warden one' },
      { slhPk: PK2.toLowerCase(), displayName: 'w2' },
      { slhPk: 'c'.repeat(64), displayName: '' },
    ]);
  });

  it('rejects malformed, duplicated and empty lists, naming the line', () => {
    expect(() => parseTrustedWardens('zz nope\n')).toThrow(/line 1/);
    expect(() => parseTrustedWardens(`${PK1} a\n${PK1.slice(2)} short\n`)).toThrow(/line 2/);
    expect(() => parseTrustedWardens(`${PK1} a\n${PK1.toUpperCase()} again\n`)).toThrow(/twice/);
    expect(() => parseTrustedWardens('# nobody\n\n')).toThrow(TrustAnchorError);
    expect(() => parseTrustedWardens(undefined as never)).toThrow(TrustAnchorError);
    const reason = (text: string) => {
      try {
        parseTrustedWardens(text);
      } catch (err) {
        return err instanceof TrustAnchorError ? err.reason : 'other';
      }
      return 'none';
    };
    expect(reason('zz nope\n')).toBe('malformed');
    expect(reason(`${PK1} a\n${PK1} b\n`)).toBe('malformed');
    expect(reason('# nobody\n')).toBe('empty');
    expect(reason(`${PK1} a\n`)).toBe('none');
  });

  it.skipIf(!REAL)(
    'describes a list in WASM: its size and the SHA-256 of the exact bytes',
    async () => {
      const runtime = createRuntime({ inline: true, wasm: REAL_WASM });
      const text = `${PK1} warden-1\n${PK2} wärden-2\n`;
      const want = createHash('sha256').update(text, 'utf8').digest('hex');
      await expect(describeTrustedWardens(text, { runtime })).resolves.toEqual({
        count: 2,
        sha256: want,
      });
      const trimmed = await describeTrustedWardens(text.trimEnd(), { runtime });
      expect(trimmed.sha256).not.toBe(want);
      await runtime.destroy();
    }
  );

  it('refuses a malformed list before loading any WASM', async () => {
    const spawned: SpyWorker[] = [];
    const runtime = fakeRuntime({}, spawned);
    await expect(describeTrustedWardens('garbage', { runtime })).rejects.toMatchObject({
      name: 'TrustAnchorError',
      reason: 'malformed',
    });
    expect(spawned).toEqual([]);
    await expect(describeTrustedWardens(`${PK1} a\n`, { runtime })).resolves.toMatchObject({
      count: 1,
    });
    expect(spawned).toHaveLength(1);
    await runtime.destroy();
  });

  it('keeps no anchor for a malformed list: init refuses it', async () => {
    const { fetchImpl } = fakeFetch(() => ({ body: info() }));
    const config = { hubUrl: 'http://hub.test', fetch: fetchImpl, trustSource: 'config' as const };
    const sdk = new WardensSDK({ ...config, trustedWardens: `${PK1} a\n${PK2} b\n` });
    await sdk.init();
    expect(sdk.trust).toEqual({ source: 'config', count: 2, sha256: null });
    const bad = new WardensSDK({ ...config, trustedWardens: 'garbage' });
    await expect(bad.init()).rejects.toBeInstanceOf(TrustAnchorError);
    expect(bad.trust).toBeNull();
  });

  it('takes a list source only with a list, and no hub source at all', () => {
    expect(
      () => new WardensSDK({ hubUrl: 'http://hub.test', trustSource: 'hub' as never })
    ).toThrow(/selfConsistency/);
    expect(
      () =>
        new WardensSDK({
          hubUrl: 'http://hub.test',
          trustSource: 'hub' as never,
          trustedWardens: `${PK1} a`,
        })
    ).toThrow(ConfigError);
    expect(() => new WardensSDK({ hubUrl: 'http://hub.test', trustSource: 'config' })).toThrow(
      ConfigError
    );
    expect(new WardensSDK({ hubUrl: 'http://hub.test' }).trust).toBeNull();
  });
});
