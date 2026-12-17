import {
  InvalidInputError,
  U64_MAX,
  WardensSDK,
  requireSafeUint,
  requireU32,
  requireU64,
  toBigUint64Array,
  toUnixSeconds,
  u64ToDecimal,
} from '../../../src';
import { readClock } from '../../../src/config';
import { fakeFetch, ID_A } from '../../helpers/fakeHub';

const TWO_64 = 1n << 64n;

/** The listed values of the SDK spec §11: each is refused, none is rounded or wrapped. */
const BAD_U64: unknown[] = [
  -TWO_64,
  -2n * TWO_64,
  -1n,
  TWO_64,
  TWO_64 + 1n,
  -1,
  2 ** 53,
  Number.MAX_SAFE_INTEGER + 2,
  0.5,
  1.000001,
  Number.NaN,
  Number.POSITIVE_INFINITY,
  Number.NEGATIVE_INFINITY,
  '1',
  null,
  undefined,
];

const integerError = (fn: () => unknown) => {
  try {
    fn();
  } catch (err) {
    return err instanceof InvalidInputError && err.reason === 'integer';
  }
  return false;
};

describe('integer boundary', () => {
  it('accepts u64 values losslessly', () => {
    expect(requireU64(0n, 'v')).toBe(0n);
    expect(requireU64(U64_MAX, 'v')).toBe(U64_MAX);
    expect(requireU64(Number.MAX_SAFE_INTEGER, 'v')).toBe(BigInt(Number.MAX_SAFE_INTEGER));
    expect(u64ToDecimal(U64_MAX, 'v')).toBe('18446744073709551615');
    expect(Array.from(toBigUint64Array([1, 2n, U64_MAX], 'votes'))).toEqual([1n, 2n, U64_MAX]);
  });

  it('rejects every listed value with InvalidInputError integer', () => {
    for (const value of BAD_U64) {
      expect(integerError(() => requireU64(value, 'weight'))).toBe(true);
      expect(integerError(() => toBigUint64Array([1n, value], 'votes'))).toBe(true);
      expect(integerError(() => toUnixSeconds(value, 'castAt'))).toBe(true);
    }
    for (const value of [-1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 1n]) {
      expect(integerError(() => requireSafeUint(value, 'count'))).toBe(true);
    }
    expect(integerError(() => requireU32(2 ** 32, 'page'))).toBe(true);
    expect(integerError(() => requireSafeUint(101, 'limit', { min: 1, max: 100 }))).toBe(true);
  });

  it('never names the value in the message: it may be a vote', () => {
    const err = (() => {
      try {
        toBigUint64Array([123456789n, -987654321n], 'votes');
      } catch (e) {
        return e as Error;
      }
    })();
    expect(err?.message).toBe('votes[1] must be a u64 (0 to 2^64 - 1)');
    expect(err?.message).not.toContain('987654321');
  });

  it('converts dates by flooring milliseconds, and refuses invalid ones', () => {
    expect(toUnixSeconds(new Date(1_781_000_000_999), 'start')).toBe(1_781_000_000);
    expect(toUnixSeconds(1_781_000_000, 'start')).toBe(1_781_000_000);
    expect(integerError(() => toUnixSeconds(new Date('not a date'), 'start'))).toBe(true);
    expect(integerError(() => toUnixSeconds(new Date(-1000), 'start'))).toBe(true);
    expect(integerError(() => toUnixSeconds(new Date(8.64e15), 'start'))).toBe(false);
  });

  it('refuses before any request: page, limit, batch number and the clock', async () => {
    const { fetchImpl, urls } = fakeFetch(() => ({ body: {} }));
    const { api } = new WardensSDK({ hubUrl: 'http://hub.test', fetch: fetchImpl });
    for (const value of BAD_U64) {
      if (value === undefined) continue;
      await expect(api.elections.batch(ID_A, value as number)).rejects.toMatchObject({
        reason: 'integer',
      });
      await expect(api.elections.list({ page: value as number })).rejects.toMatchObject({
        reason: 'integer',
      });
      await expect(api.wardens.list({ limit: value as number })).rejects.toMatchObject({
        reason: 'integer',
      });
      expect(integerError(() => readClock(() => value as number))).toBe(true);
    }
    expect(urls).toEqual([]);
  });
});
