import { WardensError } from '../errors';
import { exchange, retryAfterMs as retryAfterOf } from '../hub/http';
import type { Hex } from '../types';
import { bytesToHex, hexToBytes, normalizeId } from '../utils/hex';

/** What a gate offers (`GET /config`): its one hub, its CSP key, whether it mails, its caps. */
export interface GateConfig {
  hub: string;
  cspPublicKey: Hex;
  mail: boolean;
  limits: Record<string, number>;
}

/** An ALTCHA challenge: find `number` in `0..=maxnumber` with SHA-256(salt + number) = challenge. */
export interface GateChallenge {
  algorithm: 'SHA-256';
  challenge: Hex;
  maxnumber: number;
  salt: string;
  signature: Hex;
}

export interface InvitationResult {
  email: string;
  status: 'sent' | 'limit' | 'failed';
  error?: string;
}

/** A gate refusal: its `reason` code and, when it applies, when to try again. */
export class GateError extends WardensError {
  constructor(
    readonly reason: string,
    readonly status: number,
    readonly retryAfterMs?: number
  ) {
    super('GATE', `the gate refused: ${reason}`, { retryable: retryAfterMs !== undefined });
  }
}

const MAX_BYTES = 64 * 1024;

/** Client of a `wardens-gate` (SPEC.md "Gate"): challenges, CSP credentials, invitations. */
export class GateClient {
  readonly url: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: { url: string; fetch?: typeof fetch; timeoutMs?: number }) {
    this.url = options.url.replace(/\/+$/, '');
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  private readonly timeoutMs: number;

  config(signal?: AbortSignal): Promise<GateConfig> {
    return this.call('/config', undefined, signal);
  }

  challenge(signal?: AbortSignal): Promise<GateChallenge> {
    return this.call('/challenge', undefined, signal);
  }

  /** A credential of the gate's CSP key for `voterId`; the same voter id gets one again. */
  async requestCredential(
    request: { electionId: Hex; voterId: Hex; solution: string },
    signal?: AbortSignal
  ): Promise<Uint8Array> {
    const { credential } = await this.call<{ credential: Hex }>(
      '/csp/credential',
      {
        electionId: normalizeId(request.electionId, 'election id'),
        voterId: normalizeId(request.voterId, 'voter id'),
        solution: request.solution,
      },
      signal
    );
    return hexToBytes(credential, 'credential');
  }

  /** Mails each voter its link; `signature` is `organizer.signGateInvitations` of this list. */
  async sendInvitations(
    request: {
      electionId: Hex;
      solution: string;
      invitations: readonly { email: string; seed: Uint8Array | Hex }[];
      signature: Uint8Array;
    },
    signal?: AbortSignal
  ): Promise<InvitationResult[]> {
    const { results } = await this.call<{ results: InvitationResult[] }>(
      '/mail/invitations',
      {
        electionId: normalizeId(request.electionId, 'election id'),
        solution: request.solution,
        invitations: request.invitations.map(({ email, seed }) => ({
          email,
          seed: typeof seed === 'string' ? normalizeId(seed, 'seed') : bytesToHex(seed),
        })),
        signature: bytesToHex(request.signature),
      },
      signal
    );
    return results;
  }

  private async call<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
    const res = await exchange(
      this.fetchImpl,
      this.url + path,
      body === undefined
        ? { method: 'GET' }
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          },
      { route: path, timeoutMs: this.timeoutMs, maxBytes: MAX_BYTES, signal }
    );
    let parsed: { error?: string } & Record<string, unknown> = {};
    try {
      parsed = JSON.parse(new TextDecoder().decode(res.body)) as typeof parsed;
    } catch {
      // a proxy's page: the status speaks
    }
    if (res.status < 200 || res.status >= 300) {
      throw new GateError(
        String(parsed.error ?? `http_${res.status}`),
        res.status,
        retryAfterOf(res.headers)
      );
    }
    return parsed as T;
  }
}

const hex = (bytes: ArrayBuffer) => bytesToHex(new Uint8Array(bytes));

/** Solves an ALTCHA challenge with WebCrypto; the payload `requestCredential` takes. */
export const solveChallenge = async (c: GateChallenge, signal?: AbortSignal): Promise<string> => {
  const enc = new TextEncoder();
  for (let n = 0; n <= c.maxnumber; n++) {
    if (n % 1000 === 0) signal?.throwIfAborted();
    if (hex(await crypto.subtle.digest('SHA-256', enc.encode(c.salt + n))) === c.challenge) {
      const { algorithm, challenge, salt, signature } = c;
      return btoa(JSON.stringify({ algorithm, challenge, number: n, salt, signature }));
    }
  }
  throw new GateError('unsolvable', 0);
};
