import type { TrustSource } from '../trust/trustedWardens';
import type { Verifier } from '../verifier/types';

/** Configuration of a {@link WardensSDK}. Only `hubUrl` is required. */
export interface WardensSDKConfig {
  /** Base URL of the hub, e.g. `http://localhost:8700`. */
  hubUrl: string;

  /**
   * The trusted-wardens list, as text: one `<slh_pk hex> <display name>` per line. It is the
   * trust anchor of every check, so take it from the election's organizer or the wardens, never
   * from the hub being checked.
   */
  trustedWardens?: string;

  /**
   * Where the anchor comes from: `user` (default with a list), `config` (a list the
   * application's operator supplied) or `hub` (no list: a self-consistency check against the
   * hub's own warden list, which is not an independent verification).
   */
  trustSource?: TrustSource;

  /**
   * Runs the wasm verifier: `createVerifierWorker(...)` in a browser, `createWasmVerifier(...)`
   * in Node. Reading the JSON API needs none.
   */
  verifier?: Verifier;

  /** Replaces the global `fetch` for the JSON API. */
  fetch?: typeof fetch;

  /** Longest wait for one JSON API answer, in ms. Default 30 s. */
  timeoutMs?: number;

  /** How often a busy answer (503, code 5030) is retried. Default 2. */
  busyRetries?: number;
}
