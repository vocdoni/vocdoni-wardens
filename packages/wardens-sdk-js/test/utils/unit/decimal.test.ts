import {
  InvalidInputError,
  compareDecimal,
  formatDecimal,
  isDecimalString,
  parseDecimal,
  sumDecimals,
} from '../../../src';

describe('decimal strings', () => {
  it('accepts canonical decimal strings only', () => {
    for (const ok of ['0', '7', '10', '76861433640456465', '18446744073709551615']) {
      expect(isDecimalString(ok)).toBe(true);
    }
    for (const bad of ['', '01', '+1', '-1', '1e3', '1.0', ' 1', '1 ', '0x10', '१', 1, 1n, null]) {
      expect(isDecimalString(bad)).toBe(false);
      expect(() => parseDecimal(bad)).toThrow(InvalidInputError);
    }
  });

  it('parses exactly and refuses values above u64', () => {
    expect(parseDecimal('76861433640456465')).toBe(76861433640456465n);
    expect(parseDecimal('18446744073709551615')).toBe(2n ** 64n - 1n);
    expect(() => parseDecimal('18446744073709551616')).toThrow(InvalidInputError);
  });

  it('formats without going through a float', () => {
    expect(formatDecimal('76861433640456465')).toBe('76,861,433,640,456,465');
    expect(formatDecimal('18446744073709551615', ' ')).toBe('18 446 744 073 709 551 615');
    expect(formatDecimal('999')).toBe('999');
    expect(formatDecimal('1000')).toBe('1,000');
    expect(formatDecimal('0')).toBe('0');
    // The float route gives another number.
    expect(Number('76861433640456465').toLocaleString('en-US')).not.toBe('76,861,433,640,456,465');
  });

  it('compares and sums exactly', () => {
    expect(compareDecimal('9', '10')).toBe(-1);
    expect(compareDecimal('76861433640456465', '76861433640456464')).toBe(1);
    expect(compareDecimal('5', '5')).toBe(0);
    expect(sumDecimals(['76861433640456465', '1'])).toBe('76861433640456466');
    expect(sumDecimals([])).toBe('0');
  });
});
