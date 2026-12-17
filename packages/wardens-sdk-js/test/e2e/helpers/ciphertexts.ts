import { readFile } from 'node:fs/promises';

/** The part of the test-hooks glue (wasm-test-hooks/, `--target web`) the scan uses. */
interface HooksGlue {
  default(init: { module_or_path: Uint8Array }): Promise<unknown>;
  trusted_parse(text: string): Freeable;
  keyset_open(
    electionInfo: Uint8Array,
    electionIdHex: string,
    trusted: Freeable,
    thetaRule: boolean,
    allowThetaOne: boolean
  ): Freeable;
  envelope_ciphertexts(envelope: Uint8Array, keys: Freeable): string[];
}

interface Freeable {
  free(): void;
}

const HOOKS_DIR = new URL('../../../wasm-test-hooks/', import.meta.url);

/**
 * The delivery ciphertexts of built envelopes, read with the test-hooks build's own glue, never
 * through `WardensSDK`: the shipped `.wasm` has no such export (SDK spec §11 step 3).
 */
export const loadCiphertextReader = async () => {
  const manifest = JSON.parse(await readFile(new URL('manifest.json', HOOKS_DIR), 'utf8')) as {
    file: string;
    variant: string;
  };
  if (manifest.variant !== 'test-hooks')
    throw new Error('wasm-test-hooks/ is not the test-hooks build');
  const glue = (await import(new URL('wardens_sdk_wasm.js', HOOKS_DIR).href)) as HooksGlue;
  await glue.default({ module_or_path: await readFile(new URL(manifest.file, HOOKS_DIR)) });

  return {
    /** The hex ciphertexts of each envelope; `electionInfo` is the `GET /v1/elections/{id}` body. */
    ciphertexts(
      electionInfo: Uint8Array,
      electionId: string,
      trustedList: string,
      envelopes: readonly Uint8Array[]
    ): string[][] {
      const trusted = glue.trusted_parse(trustedList);
      try {
        const keys = glue.keyset_open(electionInfo, electionId, trusted, false, false);
        try {
          return envelopes.map(e => glue.envelope_ciphertexts(e, keys));
        } finally {
          keys.free();
        }
      } finally {
        trusted.free();
      }
    },
  };
};

/** Fragments of a ciphertext that must never be served: its hex in both cases, and base64. */
export const leakPatterns = (ctHex: string): string[] => {
  const head = ctHex.slice(0, 64);
  const tail = ctHex.slice(-64);
  return [
    head,
    tail,
    head.toUpperCase(),
    Buffer.from(head, 'hex').toString('base64').slice(0, 40),
    Buffer.from(tail, 'hex').toString('base64').slice(0, 40),
  ];
};
