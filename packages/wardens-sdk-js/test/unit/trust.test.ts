import { createHash, randomBytes } from 'node:crypto';
import {
  TrustListError,
  WardensSDK,
  parseTrustedWardens,
  sha256,
  sha256Hex,
  trustAnchorOf,
  trustListFingerprint,
} from '../../src';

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
    expect(() => parseTrustedWardens('# nobody\n\n')).toThrow(TrustListError);
    expect(() => parseTrustedWardens(undefined as never)).toThrow(TrustListError);
  });

  it('fingerprints the exact bytes, as sha256sum would', () => {
    const text = `${PK1} warden-1\n${PK2} wärden-2\n`;
    const want = createHash('sha256').update(text, 'utf8').digest('hex');
    expect(trustListFingerprint(text)).toBe(want);
    expect(trustListFingerprint(text.trimEnd())).not.toBe(want);
    expect(trustAnchorOf(text, 'config')).toMatchObject({ source: 'config', sha256: want, text });
  });

  it('keeps no anchor after a malformed list: no fallback to the previous one', () => {
    const sdk = new WardensSDK({ hubUrl: 'http://hub.test', trustedWardens: `${PK1} a\n` });
    expect(sdk.getTrustAnchor()?.source).toBe('user');
    expect(() => sdk.setTrustedWardens('garbage')).toThrow(TrustListError);
    expect(sdk.getTrustAnchor()).toBeUndefined();
  });

  it('takes the hub source only without a list, and a list source only with one', () => {
    const hub = new WardensSDK({ hubUrl: 'http://hub.test', trustSource: 'hub' });
    expect(hub.getTrustAnchor()).toEqual({ source: 'hub', text: '', sha256: null, wardens: [] });
    expect(
      () =>
        new WardensSDK({
          hubUrl: 'http://hub.test',
          trustSource: 'hub',
          trustedWardens: `${PK1} a`,
        })
    ).toThrow(TrustListError);
    expect(() => new WardensSDK({ hubUrl: 'http://hub.test', trustSource: 'config' })).toThrow(
      TrustListError
    );
    expect(new WardensSDK({ hubUrl: 'http://hub.test' }).getTrustAnchor()).toBeUndefined();
  });
});
