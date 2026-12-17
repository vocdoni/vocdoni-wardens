import { TrustAnchorError } from '../errors';
import type { Hex } from '../types';
import { sha256Hex } from '../utils/sha256';

/**
 * Where a check's trust anchor comes from. `user`: a list the reader supplied. `config`: a list
 * the application's operator supplied. `hub`: the hub's own `/v1/wardens`, which makes a check a
 * self-consistency check and never an independent verification.
 */
export type TrustSource = 'user' | 'config' | 'hub';

/** One line of a trusted-wardens list. */
export interface TrustedWarden {
  /** SLH-DSA public key, 64 lowercase hex characters. */
  slhPk: string;
  displayName: string;
}

/** The configured anchor: `sha256` of the exact text is computed in WASM, `null` until it loads. */
export interface TrustAnchor {
  source: 'user' | 'config';
  count: number;
  sha256: Hex | null;
}

/**
 * Checks a trusted-wardens list's syntax: one `<slh_pk hex (64 chars)> <display name>` per line,
 * blank and `#` lines ignored, no key twice (the Rust `parse_warden_list` grammar). Throws
 * {@link TrustAnchorError} `malformed`, or `empty` when no warden is listed.
 */
export const parseTrustedWardens = (text: string): TrustedWarden[] => {
  if (typeof text !== 'string') {
    throw new TrustAnchorError('malformed', 'the trusted list is not text');
  }
  const wardens: TrustedWarden[] = [];
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const [, hex, name = ''] = /^(\S+)(?:\s+(.*))?$/.exec(line) ?? [];
    if (!/^[0-9a-fA-F]{64}$/.test(hex ?? '')) {
      throw new TrustAnchorError(
        'malformed',
        `line ${i + 1}: expected a 64-character hex public key`
      );
    }
    const slhPk = hex.toLowerCase();
    if (seen.has(slhPk)) {
      throw new TrustAnchorError('malformed', `line ${i + 1}: this public key is listed twice`);
    }
    seen.add(slhPk);
    wardens.push({ slhPk, displayName: name.trim() });
  });
  if (wardens.length === 0) throw new TrustAnchorError('empty', 'the trusted list has no wardens');
  return wardens;
};

/**
 * SHA-256 of the list text's UTF-8 bytes, lowercase hex: `sha256sum trusted.txt` when the text
 * is the file byte for byte.
 * @deprecated The WASM computes the fingerprint with the parsed list.
 */
export const trustListFingerprint = (text: string): string => sha256Hex(text);
