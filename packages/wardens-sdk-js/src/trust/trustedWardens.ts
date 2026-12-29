import { TrustAnchorError, WasmError } from '../errors';
import { runtimeOption } from '../keys/signRequest';
import type { WardensRuntime } from '../runtime/types';
import type { TrustedSetJson } from '../runtime/wasmTypes';
import type { Hex } from '../types';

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

/** A trusted list as the WASM reads it: its wardens and the SHA-256 of the exact text. */
export interface TrustedWardensSummary {
  count: number;
  sha256: Hex;
}

/**
 * Parses a trusted list in WASM, as every check does, and returns its size and fingerprint:
 * what an application shows before a run. Throws {@link TrustAnchorError} on a malformed list.
 */
export const describeTrustedWardens = async (
  text: string,
  options?: { runtime?: WardensRuntime }
): Promise<TrustedWardensSummary> => {
  const runtime = runtimeOption(options);
  parseTrustedWardens(text);
  const described = JSON.parse(await runtime.call('trusted_describe', [text])) as TrustedSetJson;
  if (!Number.isSafeInteger(described.count) || !/^[0-9a-f]{64}$/.test(described.sha256)) {
    throw new WasmError('worker', 'the WASM described the trusted list wrongly');
  }
  return { count: described.count, sha256: described.sha256 };
};
