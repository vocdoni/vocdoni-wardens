import { TrustListError } from '../core/errors';
import { sha256Hex } from '../utils/sha256';

/**
 * Where a trust anchor comes from. `user`: a list the reader supplied. `config`: a list the
 * operator of the application supplied. `hub`: the hub's own `/v1/wardens`, which makes a check
 * a self-consistency check and never an independent verification.
 */
export type TrustSource = 'user' | 'config' | 'hub';

/** One line of a trusted-wardens list. */
export interface TrustedWarden {
  /** SLH-DSA public key, 64 lowercase hex characters. */
  slhPk: string;
  displayName: string;
}

/** The trust anchor of a check: who says which wardens are genuine. */
export interface TrustAnchor {
  source: TrustSource;
  /** The list text handed to the verifier, byte for byte; empty for `hub`. */
  text: string;
  /** SHA-256 of `text`, or `null` for `hub`. */
  sha256: string | null;
  wardens: TrustedWarden[];
}

/**
 * Parses a trusted-wardens list: one `<slh_pk hex (64 chars)> <display name>` per line, blank
 * lines and `#` lines ignored: the grammar of the Rust `parse_warden_list`. A repeated key is an
 * error as in the Rust SDK; an empty list is refused too, since it can anchor nothing.
 */
export const parseTrustedWardens = (text: string): TrustedWarden[] => {
  if (typeof text !== 'string') throw new TrustListError('the trusted list is not text');
  const wardens: TrustedWarden[] = [];
  const seen = new Set<string>();
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const [, hex, name = ''] = /^(\S+)(?:\s+(.*))?$/.exec(line) ?? [];
    if (!/^[0-9a-fA-F]{64}$/.test(hex ?? '')) {
      throw new TrustListError(`line ${i + 1}: expected a 64-character hex public key`);
    }
    const slhPk = hex.toLowerCase();
    if (seen.has(slhPk)) throw new TrustListError(`line ${i + 1}: this public key is listed twice`);
    seen.add(slhPk);
    wardens.push({ slhPk, displayName: name.trim() });
  });
  if (wardens.length === 0) throw new TrustListError('the trusted list has no wardens');
  return wardens;
};

/**
 * SHA-256 of the list text's UTF-8 bytes, lowercase hex. Equals `sha256sum trusted.txt` when the
 * text is the file byte for byte, final newline included.
 */
export const trustListFingerprint = (text: string): string => sha256Hex(text);

/** Builds the anchor of a list; throws {@link TrustListError} when it is malformed. */
export const trustAnchorOf = (text: string, source: 'user' | 'config' = 'user'): TrustAnchor => ({
  source,
  text,
  sha256: trustListFingerprint(text),
  wardens: parseTrustedWardens(text),
});

/** The anchor of a self-consistency check against the hub's own warden list. */
export const hubTrustAnchor = (): TrustAnchor => ({
  source: 'hub',
  text: '',
  sha256: null,
  wardens: [],
});
