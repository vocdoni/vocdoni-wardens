import { WardensInputError } from '../core/errors';

/**
 * A protocol u64 (a tally, a sum, a weight, `maxValue`) as the API serves it: canonical decimal
 * digits. It stays a string end to end, since a JSON number loses precision above 2^53.
 */
export type DecimalString = string;

const CANONICAL = /^(0|[1-9][0-9]*)$/;
const U64_MAX = 18446744073709551615n;

/** Whether `value` is a canonical decimal string: no sign, exponent, space or leading zero. */
export const isDecimalString = (value: unknown): value is DecimalString =>
  typeof value === 'string' && CANONICAL.test(value);

/** The exact value of a decimal string; throws on anything else, numbers included. */
export const parseDecimal = (value: unknown): bigint => {
  if (!isDecimalString(value)) {
    throw new WardensInputError(`not a canonical decimal string: ${typeof value} ${String(value)}`);
  }
  const n = BigInt(value);
  if (n > U64_MAX) throw new WardensInputError(`decimal string above u64: ${value}`);
  return n;
};

/** Groups the digits in threes for display, never through a floating-point number. */
export const formatDecimal = (value: DecimalString, separator = ','): string => {
  parseDecimal(value);
  return value.replace(/\B(?=(\d{3})+(?!\d))/g, separator);
};

/** Orders two decimal strings by value. */
export const compareDecimal = (a: DecimalString, b: DecimalString): number => {
  const x = parseDecimal(a);
  const y = parseDecimal(b);
  return x < y ? -1 : x > y ? 1 : 0;
};

/** The exact sum of decimal strings, as a decimal string. */
export const sumDecimals = (values: readonly DecimalString[]): DecimalString =>
  values.reduce((acc, v) => acc + parseDecimal(v), 0n).toString();
