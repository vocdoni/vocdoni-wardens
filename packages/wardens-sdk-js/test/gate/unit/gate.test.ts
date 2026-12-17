import { createHash } from 'node:crypto';
import {
  GateClient,
  GateError,
  isReceiptCode,
  solveChallenge,
  type GateChallenge,
} from '../../../src';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

/** A gate answering `answers[path]`, recording what it was sent. */
const fakeGate = (
  answers: Record<string, { status?: number; body: unknown; headers?: Record<string, string> }>
) => {
  const sent: { path: string; method: string; body: unknown }[] = [];
  const fetchImpl = ((input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    sent.push({
      path: url.pathname,
      method: init?.method ?? 'GET',
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    const a = answers[url.pathname] ?? { status: 404, body: { error: 'not_found' } };
    return Promise.resolve(
      new Response(JSON.stringify(a.body), { status: a.status ?? 200, headers: a.headers })
    );
  }) as typeof fetch;
  return { sent, gate: new GateClient({ url: 'http://gate.test/', fetch: fetchImpl }) };
};

describe('the gate client', () => {
  it('reads the config, asks a credential and sends invitations as the gate takes them', async () => {
    const { sent, gate } = fakeGate({
      '/config': { body: { hub: 'http://hub.test', cspPublicKey: 'aa', mail: true, limits: {} } },
      '/csp/credential': { body: { credential: '0a0b' } },
      '/mail/invitations': { body: { results: [{ email: 'a@x.org', status: 'sent' }] } },
    });
    expect((await gate.config()).mail).toBe(true);
    const id = 'AB'.repeat(32);
    expect(
      await gate.requestCredential({ electionId: id, voterId: 'cd'.repeat(32), solution: 's' })
    ).toEqual(new Uint8Array([10, 11]));
    const results = await gate.sendInvitations({
      electionId: id,
      solution: 's',
      invitations: [{ email: 'a@x.org', seed: new Uint8Array(32).fill(1) }],
      signature: new Uint8Array([1, 2]),
    });
    expect(results).toEqual([{ email: 'a@x.org', status: 'sent' }]);
    expect(sent.map(s => `${s.method} ${s.path}`)).toEqual([
      'GET /config',
      'POST /csp/credential',
      'POST /mail/invitations',
    ]);
    expect(sent[2].body).toEqual({
      electionId: 'ab'.repeat(32),
      solution: 's',
      invitations: [{ email: 'a@x.org', seed: '01'.repeat(32) }],
      signature: '0102',
    });
  });

  it('turns a refusal into a GateError with its reason and Retry-After', async () => {
    const { gate } = fakeGate({
      '/challenge': {
        status: 429,
        body: { error: 'rate_limited', message: 'slow down', retryAfter: 7 },
        headers: { 'retry-after': '7' },
      },
    });
    const err = await gate.challenge().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GateError);
    expect(err).toMatchObject({ reason: 'rate_limited', status: 429, retryAfterMs: 7000 });
  });

  it('solves an ALTCHA challenge into the payload the gate checks', async () => {
    const salt = 'abc?expires=9999999999';
    const c: GateChallenge = {
      algorithm: 'SHA-256',
      challenge: sha(`${salt}1234`),
      maxnumber: 5000,
      salt,
      signature: 'ff',
    };
    const payload = JSON.parse(atob(await solveChallenge(c))) as Record<string, unknown>;
    expect(payload).toEqual({
      algorithm: 'SHA-256',
      challenge: c.challenge,
      number: 1234,
      salt,
      signature: 'ff',
    });
    await expect(solveChallenge({ ...c, maxnumber: 10 })).rejects.toBeInstanceOf(GateError);
  });
});

describe('isReceiptCode', () => {
  it('tells a code apart by its shape', () => {
    const code = 'A'.repeat(129) + '_';
    expect(isReceiptCode(code)).toBe(true);
    expect(isReceiptCode(` ${code}\n`)).toBe(true);
    for (const bad of [
      'A'.repeat(129),
      'A'.repeat(131),
      `${'A'.repeat(129)}+`,
      `${'A'.repeat(129)}=`,
      42,
    ]) {
      expect(isReceiptCode(bad)).toBe(false);
    }
  });
});
