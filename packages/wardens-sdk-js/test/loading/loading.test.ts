import type { ChildProcess } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { info } from '../helpers/fakeHub';
import { serve, type Served } from './serve';
import { WORK, bin, installed, launchChromium, node, prepare, start, type Browser } from './work';

// The fixtures run against the package as packed, never against src/ or dist/ directly.
const OK = { worker: 'ok', inline: 'ok' };
const fx = (name: string) => join(WORK, 'fx', name);

let hub: Served;
let browser: Browser;
const stopAfter: (() => Promise<void> | void)[] = [];

beforeAll(async () => {
  await prepare();
  hub = await serve(null, {
    route: (req, res) => {
      res.setHeader('access-control-allow-origin', '*');
      if (req.url !== '/explorer/v1/info') return false;
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(info()));
      return true;
    },
  });
  browser = await launchChromium();
}, 300_000);

afterAll(async () => {
  for (const stop of stopAfter.reverse()) await stop();
  await browser?.close();
  await hub?.close();
});

/** Opens `url`, waits for the fixture page's verdict and returns it. */
const visit = async (url: string) => {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    const failures: string[] = [];
    page.on('pageerror', (e: { message: string }) => failures.push(e.message));
    await page.goto(`${url}?hub=${encodeURIComponent(`http://127.0.0.1:${hub.port}`)}`);
    await page.waitForFunction('window.__result', undefined, { timeout: 120_000 });
    return { result: await page.evaluate<Record<string, unknown>>('window.__result'), failures };
  } finally {
    await context.close();
  }
};

describe('the packed tarball', () => {
  it('ships the files of the exports map', () => {
    const dist = readdirSync(join(installed(), 'dist'));
    for (const f of [
      'index.mjs',
      'index.cjs',
      'index.node.mjs',
      'index.node.cjs',
      'index.d.ts',
      'index.d.cts',
      'worker.browser.mjs',
      'worker.node.mjs',
      'inline.mjs',
      'wardens_sdk_wasm_bg.wasm',
    ]) {
      expect(dist, f).toContain(f);
    }
  });
});

describe.each(['esm', 'cjs'])('Node %s', kind => {
  it('runs init() and self_test() in both modes, and refuses a corrupted wasm', async () => {
    const out = await node(['check.mjs', kind, `http://127.0.0.1:${hub.port}`], fx('node'));
    expect(JSON.parse(out.trim().split('\n').pop() as string)).toEqual({
      ...OK,
      corrupt: 'WasmError:integrity',
    });
  }, 120_000);
});

describe('browser bundlers', () => {
  it('Vite dev runs init() and self_test() in both modes', async () => {
    const port = 5200 + Math.floor(Math.random() * 500);
    const server: ChildProcess = await start(
      [bin('vite/bin/vite.js'), '--host', '127.0.0.1', '--port', String(port), '--strictPort'],
      fx('vite'),
      /Local:/,
      `http://127.0.0.1:${port}/`
    );
    stopAfter.push(() => void server.kill());
    const { result, failures } = await visit(`http://127.0.0.1:${port}/`);
    expect(result).toEqual({ ok: true, ...OK });
    expect(failures).toEqual([]);
  }, 180_000);

  it('Vite build runs init() and self_test() in both modes', async () => {
    await node([bin('vite/bin/vite.js'), 'build'], fx('vite'));
    const site = await serve(join(fx('vite'), 'dist'));
    stopAfter.push(() => site.close());
    const { result, failures } = await visit(`http://127.0.0.1:${site.port}/`);
    expect(result).toEqual({ ok: true, ...OK });
    expect(failures).toEqual([]);
  }, 180_000);

  it('webpack 5 runs init() and self_test() in both modes', async () => {
    await node([bin('webpack-cli/bin/cli.js'), '--config', 'webpack.config.js'], fx('webpack'));
    const site = await serve(join(fx('webpack'), 'dist'));
    stopAfter.push(() => site.close());
    const { result, failures } = await visit(`http://127.0.0.1:${site.port}/`);
    expect(result).toEqual({ ok: true, ...OK });
    expect(failures).toEqual([]);
  }, 180_000);

  it('a Vite build of a page that imports only ExplorerApi loads no wasm glue', async () => {
    await node([bin('vite/bin/vite.js'), 'build'], fx('explorer-only'));
    const dist = join(fx('explorer-only'), 'dist');
    // Vite emits the `new URL()` assets of any module it transforms, used or not: what counts is
    // what the page can reach, from index.html through the files each one names.
    const reached = new Set<string>();
    const queue = [
      ...readFileSync(join(dist, 'index.html'), 'utf8').matchAll(/src="\/([^"]+)"/g),
    ].map(m => m[1]);
    while (queue.length > 0) {
      const name = queue.pop() as string;
      if (reached.has(name)) continue;
      reached.add(name);
      if (/\.(js|mjs)$/.test(name)) {
        const code = readFileSync(join(dist, name), 'utf8');
        queue.push(...[...code.matchAll(/assets\/[\w.-]+/g)].map(m => m[0]));
      }
    }
    expect([...reached].filter(f => /wasm|worker|inline/.test(f))).toEqual([]);
    const code = [...reached].map(f => readFileSync(join(dist, f), 'utf8')).join('\n');
    expect(code).toContain('explorer/v1');
    for (const marker of ['__wbindgen', 'WebAssembly', 'wardens_sdk_wasm', 'worker.browser']) {
      expect(code, marker).not.toContain(marker);
    }
  }, 180_000);
});
