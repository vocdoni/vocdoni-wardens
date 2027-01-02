import { cpSync } from 'node:fs';
import { createServer, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { verifiedHandler } from '../helpers/httpHub';
import { VERIFIED, apiError, electionPath, submitResponse } from '../helpers/verifiedFixture';
import { serve, type Served } from '../loading/serve';
import { FIXTURES, WORK, bin, launchChromium, node, prepare, type Browser } from '../loading/work';

// Two names that are neither localhost nor secure contexts: the hub is a second origin.
const APP_HOST = 'app.wardens.test';
const HUB_HOST = 'hub.wardens.test';
const CSP = "script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'";

interface Timed<T> {
  value: T;
  maxGap: number;
  ticks: number;
  ms: number;
}
interface Wardens {
  init(): Promise<{ selfTest: string; secure: boolean; subtle: string }>;
  cast(): Promise<
    Timed<{
      status: string;
      attempts: number;
      stages: { stage: string; waitMs?: number; at: number }[];
      proof: { maxGap: number; ticks: number; ms: number };
    }>
  >;
  castAndAbort(): Promise<{
    outcome: string;
    rejectedAfterMs: number;
    usable: boolean;
    maxGap: number;
    ticks: number;
  }>;
  longWork(): Promise<Timed<{ built: number }>>;
  verify(): Promise<Timed<{ verdict: string; state: string; error?: string }>>;
  verifyAndCancel(): Promise<{ verdict: string; maxGap: number; ticks: number; ms: number }>;
  destroy(): Promise<void>;
}

const body = (req: IncomingMessage) =>
  new Promise<void>(resolve => {
    req.on('data', () => undefined);
    req.on('end', resolve);
  });

/**
 * The recorded verified election as a CORS hub: its GETs, and `POST /batches` answering 503 with
 * `Retry-After: 1` once, then queuing the ballot.
 */
const mockHub = async (appOrigin: string) => {
  const posts: number[] = [];
  const server = createServer((req, res) => {
    void body(req).then(() => {
      res.setHeader('access-control-allow-origin', appOrigin);
      res.setHeader('access-control-expose-headers', 'retry-after');
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'access-control-allow-methods': 'GET, POST, OPTIONS',
          'access-control-allow-headers': 'content-type, accept, wardens-protocol',
          'access-control-max-age': '600',
        });
        res.end();
        return;
      }
      const { pathname: path, search } = new URL(req.url ?? '/', 'http://x');
      if (req.method === 'POST' && path === `${electionPath}/batches`) {
        posts.push(Date.now());
        const first = posts.length === 1;
        res.writeHead(first ? 503 : 202, {
          'content-type': 'application/octet-stream',
          ...(first ? { 'retry-after': '1' } : {}),
        });
        res.end(first ? apiError('Unavailable') : submitResponse({ outcome: 'queued', seq: 0 }));
        return;
      }
      const answer = verifiedHandler({ method: req.method ?? 'GET', path, search }) ?? {
        status: 404,
        body: apiError('NotFound'),
      };
      const bytes = answer.body instanceof Uint8Array;
      res.writeHead(answer.status ?? 200, {
        'content-type': bytes ? 'application/octet-stream' : 'application/json',
      });
      res.end(bytes ? (answer.body as Uint8Array) : JSON.stringify(answer.body));
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    posts,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
};

describe('the voting page in Chromium (AC12)', () => {
  let browser: Browser;
  let site: Served;
  let hub: Awaited<ReturnType<typeof mockHub>>;
  const wasmTypes: string[] = [];
  const violations: string[] = [];
  let wardens: <K extends keyof Wardens>(
    name: K,
    ...args: Parameters<Wardens[K]>
  ) => Promise<Awaited<ReturnType<Wardens[K]>>>;
  let context: Awaited<ReturnType<Browser['newContext']>>;

  beforeAll(async () => {
    await prepare();
    const dir = join(WORK, 'fx', 'browser');
    cpSync(join(FIXTURES, '..', '..', 'browser', 'page'), dir, { recursive: true });
    await node([bin('vite/bin/vite.js'), 'build'], dir);

    // The app server takes any free port (a fixed one collides on a shared runner); the hub
    // needs that origin, and the config route reads the hub's port only when the page asks.
    site = await serve(join(dir, 'dist'), {
      headers: { 'content-security-policy': CSP },
      route: (req, res) => {
        if (req.url !== '/config.json') return false;
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({
            hub: `http://${HUB_HOST}:${hub.port}`,
            electionId: VERIFIED.electionId,
            trusted: VERIFIED.trusted,
            counted: VERIFIED.counted,
            now: VERIFIED.start + 60,
          })
        );
        return true;
      },
    });
    const appPort = site.port;
    hub = await mockHub(`http://${APP_HOST}:${appPort}`);
    browser = await launchChromium([`--host-resolver-rules=MAP *.wardens.test 127.0.0.1`]);
    context = await browser.newContext();
    const page = await context.newPage();
    page.on('console', (m: { text(): string }) => {
      if (/Content Security Policy/i.test(m.text())) violations.push(m.text());
    });
    page.on('pageerror', (e: { message: string }) => violations.push(e.message));
    page.on('response', (r: { url(): string; headers(): Record<string, string> }) => {
      if (r.url().endsWith('.wasm')) wasmTypes.push(r.headers()['content-type'] ?? '');
    });
    await page.goto(`http://${APP_HOST}:${appPort}/`);
    await page.waitForFunction('window.__ready', undefined, { timeout: 60_000 });
    wardens = (name, ...args) =>
      page.evaluate(`window.wardens.${name}(...${JSON.stringify(args)})`) as never;
  }, 300_000);

  afterAll(async () => {
    await wardens?.('destroy').catch(() => undefined);
    await context?.close();
    await browser?.close();
    await site?.close();
    await hub?.close();
  });

  it('initializes on an insecure origin and passes the wasm self test', async () => {
    const init = await wardens('init');
    // No crypto.subtle here: the vendored SHA-256 checked the pin.
    expect(init).toEqual({ selfTest: 'ok', secure: false, subtle: 'undefined' });
  });

  it('casts a verified ballot while a 50 ms timer keeps firing and honours Retry-After', async () => {
    const cast = await wardens('cast');
    expect(cast.value.status).toBe('queued');
    expect(cast.value.attempts).toBe(2);
    const retry = cast.value.stages.find(s => s.stage === 'retrying');
    expect(retry?.waitMs).toBeGreaterThanOrEqual(1000);
    expect(hub.posts).toHaveLength(2);
    expect(hub.posts[1] - hub.posts[0]).toBeGreaterThanOrEqual(1000);

    // The proof must be long enough to mean something, and the timer must not stall during it.
    const { proof } = cast.value;
    expect(proof.ms).toBeGreaterThan(300);
    expect(proof.maxGap).toBeLessThan(250);
    expect(proof.ticks).toBeGreaterThan(proof.ms / 50 / 2);
    expect(cast.maxGap).toBeLessThan(250);
  });

  it('keeps the timer firing during a long work operation', async () => {
    const run = await wardens('longWork');
    expect(run.value.built).toBe(6);
    expect(run.ms).toBeGreaterThan(1500);
    expect(run.maxGap).toBeLessThan(250);
    expect(run.ticks).toBeGreaterThan(run.ms / 50 / 2);
  });

  it('verifies the election in a worker and cancels a run at once', async () => {
    const run = await wardens('verify');
    expect(run.value).toMatchObject({ verdict: 'verified', state: 'finished' });

    const cancelled = await wardens('verifyAndCancel');
    expect(cancelled.verdict).toBe('cancelled');
    expect(cancelled.maxGap).toBeLessThan(250);
  });

  it('cancels a cast during its proof and stays usable', async () => {
    const aborted = await wardens('castAndAbort');
    expect(aborted.outcome).not.toBe('completed');
    expect(aborted.rejectedAfterMs).toBeLessThan(2000);
    expect(aborted.usable).toBe(true);
    expect(aborted.maxGap).toBeLessThan(500);
  });

  it('served the wasm as application/wasm under the content security policy', () => {
    expect(wasmTypes.length).toBeGreaterThan(0);
    expect(new Set(wasmTypes)).toEqual(new Set(['application/wasm']));
    expect(violations).toEqual([]);
  });
});
