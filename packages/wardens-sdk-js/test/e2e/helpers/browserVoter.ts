import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { hostname } from 'node:os';
import { basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import type * as Sdk from '../../../src';

// The SDK package has no Playwright dependency; the explorer's (same workspace) drives Chromium.
const explorerRequire = createRequire(
  fileURLToPath(new URL('../../../../../apps/explorer/package.json', import.meta.url))
);

interface PwPage {
  goto(url: string): Promise<unknown>;
  waitForFunction(fn: () => unknown): Promise<unknown>;
  evaluate<R, A>(fn: (arg: A) => R | Promise<R>, arg: A): Promise<R>;
  on(event: 'pageerror', listener: (error: Error) => void): void;
}
interface PwBrowser {
  newPage(): Promise<PwPage>;
  close(): Promise<void>;
}
interface Pw {
  chromium: { launch(): Promise<PwBrowser> };
}

/** What the page exposes: the browser build of the SDK and the voter's key. */
interface PageGlobals {
  wardens: typeof Sdk;
  voterKey: Sdk.LocalSigner;
}

const DIST = new URL('../../../dist/', import.meta.url);
const TYPES: Record<string, string> = {
  '.mjs': 'text/javascript',
  '.js': 'text/javascript',
  '.wasm': 'application/wasm',
  '.map': 'application/json',
};
const PAGE = `<!doctype html><meta charset="utf-8"><title>wardens e2e voter</title>
<script type="module">import * as wardens from '/dist/index.mjs'; globalThis.wardens = wardens;</script>`;

export interface BrowserCast {
  receipt: Sdk.Receipt;
  status: string;
  /** Hex of the built envelope, for the ciphertext scan. */
  envelope: string;
  secureContext: boolean;
}

/**
 * A voter in Chromium on the SDK's browser build (dist/index.mjs, its worker and `.wasm`), served
 * from this host's name rather than localhost: a plain-http page, so no `crypto.subtle`.
 */
export const startBrowserVoter = async () => {
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://page').pathname;
    if (path === '/') {
      res.writeHead(200, { 'content-type': 'text/html' }).end(PAGE);
      return;
    }
    const name = basename(path);
    const type = TYPES[name.slice(name.lastIndexOf('.'))];
    if (path !== `/dist/${name}` || !type) {
      res.writeHead(404).end();
      return;
    }
    void readFile(new URL(name, DIST)).then(
      bytes => res.writeHead(200, { 'content-type': type }).end(bytes),
      () => res.writeHead(404).end()
    );
  });
  await new Promise<void>(resolve => server.listen(0, '0.0.0.0', resolve));
  const origin = `http://${hostname()}:${(server.address() as AddressInfo).port}`;

  const { chromium } = explorerRequire('@playwright/test') as Pw;
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const pageErrors: string[] = [];
  page.on('pageerror', e => pageErrors.push(e.message));
  await page.goto(`${origin}/`);
  await page.waitForFunction(() => 'wardens' in globalThis);

  return {
    origin,
    pageErrors,
    /** Generates the voter's key in the page's `keys` worker; its public key as hex. */
    generateKey: () =>
      page.evaluate(async () => {
        const g = globalThis as unknown as PageGlobals;
        g.voterKey = await g.wardens.LocalSigner.generate();
        const pk = await g.voterKey.getPublicKey();
        return Array.from(pk, b => b.toString(16).padStart(2, '0')).join('');
      }, null),
    /** Casts one ballot from the page with its own SDK instance. */
    cast: (arg: { hubUrl: string; trustedWardens: string; electionId: string; votes: number[] }) =>
      page.evaluate(async ({ hubUrl, trustedWardens, electionId, votes }): Promise<BrowserCast> => {
        const g = globalThis as unknown as PageGlobals;
        const sdk = new g.wardens.WardensSDK({ hubUrl, trustedWardens, signer: g.voterKey });
        await sdk.init();
        let envelope = '';
        const cast = await sdk.castBallot(
          { electionId, votes },
          {
            onBuilt: b => {
              envelope = Array.from(b.envelope, x => x.toString(16).padStart(2, '0')).join('');
            },
          }
        );
        await sdk.destroy();
        return {
          receipt: cast.receipt,
          status: cast.status,
          envelope,
          secureContext: isSecureContext,
        };
      }, arg),
    close: async () => {
      await page.evaluate(async () => {
        await (globalThis as unknown as PageGlobals).voterKey?.destroy();
      }, null);
      await browser.close();
      await new Promise<void>(resolve => server.close(() => resolve()));
    },
  };
};

export type BrowserVoter = Awaited<ReturnType<typeof startBrowserVoter>>;
