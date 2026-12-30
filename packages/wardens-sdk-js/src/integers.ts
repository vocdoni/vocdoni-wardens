import { InvalidInputError } from './errors';
import type { UnixSeconds } from './types';

/** 2^64 - 1. */
export const U64_MAX = (1n << 64n) - 1n;
export const U32_MAX = 0xffff_ffff;

export interface IntegerBounds {
  min?: number;
  max?: number;
}

// The value itself stays out of the message: it may be a vote or a weight.
const refuse = (what: string, rule: string) =>
  new InvalidInputError('integer', `${what} must be ${rule}`);

/**
 * A count, index, size or time given as a number: finite, a safe integer and within `bounds`
 * (default 0 to 2^53 - 1). Nothing is rounded.
 */
export const requireSafeUint = (
  value: unknown,
  what: string,
  { min = 0, max = Number.MAX_SAFE_INTEGER }: IntegerBounds = {}
): number => {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    throw refuse(what, `an integer from ${min} to ${max}`);
  }
  return value;
};

/** A u32, e.g. a page or a batch number. */
export const requireU32 = (value: unknown, what: string): number =>
  requireSafeUint(value, what, { max: U32_MAX });

/**
 * A protocol u64: a bigint in [0, 2^64 - 1], or a number that is a non-negative safe integer.
 * Never reduced modulo 2^64.
 */
export const requireU64 = (value: unknown, what: string): bigint => {
  if (typeof value === 'bigint') {
    if (value < 0n || value > U64_MAX) throw refuse(what, 'a u64 (0 to 2^64 - 1)');
    return value;
  }
  if (typeof value === 'number') return BigInt(requireSafeUint(value, what));
  throw refuse(what, 'a bigint or a safe integer number');
};

/** A u64 as the canonical decimal string the WASM DTOs carry. */
export const u64ToDecimal = (value: unknown, what: string): string =>
  requireU64(value, what).toString();

/** Checks every value before the typed array exists, which would wrap them silently. */
export const toBigUint64Array = (values: readonly unknown[], what: string): BigUint64Array => {
  if (!Array.isArray(values)) throw refuse(what, 'a list of u64 values');
  const checked = values.map((v, i) => requireU64(v, `${what}[${i}]`));
  return BigUint64Array.from(checked);
};

/** Unix seconds from a number of seconds or a valid `Date` (floor of milliseconds / 1000). */
export const toUnixSeconds = (value: unknown, what: string): UnixSeconds => {
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) throw refuse(what, 'a valid date');
    return requireSafeUint(Math.floor(ms / 1000), what);
  }
  return requireSafeUint(value, what);
};
