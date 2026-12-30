import { execFile, spawn, type ChildProcess } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export const PACKAGE = here('../../');
/** Git-ignored: the packed tarball, its install with the bundlers, the fixtures' build output. */
export const WORK = here('./.work/');
export const FIXTURES = here('./fixtures/');

// Pinned, so a run today is a run next year; they live here, outside the workspace lockfile.
const TOOLS = {
  vite: '8.4.4',
  webpack: '5.113.0',
  'webpack-cli': '7.3.3',
  'playwright-core': '1.66.0',
};

/**
 * Packs the SDK as `npm pack` would publish it, installs the tarball next to the bundlers in
 * `.work/` and copies the fixtures there: what is tested is the file set of the package.
 */
export const prepare = async (): Promise<void> => {
  if (!existsSync(join(PACKAGE, 'dist', 'index.mjs'))) {
    throw new Error('no dist/: run `pnpm build` first (it needs scripts/sdk-wasm-build.sh)');
  }
  mkdirSync(WORK, { recursive: true });
  for (const old of readdirSync(WORK).filter(n => n.endsWith('.tgz'))) rmSync(join(WORK, old));
  const packed = await run('npm', ['pack', PACKAGE, '--pack-destination', WORK, '--silent']);
  const tarball = packed.stdout.trim().split('\n').pop() as string;
  writeFileSync(
    join(WORK, 'package.json'),
    JSON.stringify(
      {
        name: 'loading-work',
        private: true,
        type: 'module',
        dependencies: { ...TOOLS, '@vocdoni/wardens-sdk': `file:./${tarball}` },
      },
      null,
      2
    )
  );
  // The tarball changes with every build, and so would its recorded integrity.
  rmSync(join(WORK, 'package-lock.json'), { force: true });
  rmSync(join(WORK, 'node_modules', '@vocdoni'), { recursive: true, force: true });
  await run('npm', ['install', '--no-audit', '--no-fund', '--prefer-offline'], { cwd: WORK });
  rmSync(join(WORK, 'fx'), { recursive: true, force: true });
  cpSync(FIXTURES, join(WORK, 'fx'), { recursive: true });
  // The shared page and its html are part of each bundler fixture.
  for (const name of ['vite', 'webpack']) {
    for (const file of ['page.js', 'index.html'])
      cpSync(join(FIXTURES, 'shared', file), join(WORK, 'fx', name, file));
  }
};

/** The root of the packed SDK as installed, for assertions on its files. */
export const installed = () => join(WORK, 'node_modules', '@vocdoni', 'wardens-sdk');

export const bin = (path: string) => join(WORK, 'node_modules', path);

/** Runs `node args` in `cwd`; resolves with stdout, rejects with the whole output on failure. */
export const node = async (args: string[], cwd: string): Promise<string> => {
  try {
    return (await run(process.execPath, args, { cwd, timeout: 240_000 })).stdout;
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string; message: string };
    throw new Error(
      `node ${args.join(' ')} failed:\n${e.stdout ?? ''}\n${e.stderr ?? ''}\n${e.message}`
    );
  }
};

/**
 * Starts `node args` in `cwd` and resolves once `ready` appears in its output or, when `url` is
 * given, once that URL answers: dev servers on CI runners may print nothing to a pipe.
 */
export const start = (
  args: string[],
  cwd: string,
  ready: RegExp,
  url?: string
): Promise<ChildProcess> =>
  new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let done = false;
    const finish = () => {
      done = true;
      resolve(child);
    };
    const onData = (chunk: Buffer) => {
      out += chunk.toString();
      if (ready.test(out)) finish();
    };
    child.stdout?.on('data', onData);
    child.stderr?.on('data', onData);
    child.on('exit', code =>
      reject(new Error(`exited ${String(code)} before it was ready:\n${out}`))
    );
    const poll = async () => {
      while (url && !done) {
        try {
          if ((await fetch(url)).ok) return finish();
        } catch {
          // Not listening yet.
        }
        await new Promise(r => setTimeout(r, 250));
      }
    };
    void poll();
    setTimeout(() => {
      done = true;
      reject(new Error(`not ready in 120 s:\n${out}`));
    }, 120_000).unref();
  });

interface Page {
  goto(url: string, options?: { waitUntil?: string }): Promise<unknown>;
  waitForFunction(fn: string, arg?: unknown, options?: { timeout?: number }): Promise<unknown>;
  evaluate<T>(fn: string): Promise<T>;
  on(event: string, listener: (arg: never) => void): void;
}
export interface Browser {
  newContext(): Promise<{ newPage(): Promise<Page>; close(): Promise<void> }>;
  close(): Promise<void>;
}

/** Chromium from the playwright-core of `.work/`. */
export const launchChromium = async (args: string[] = []): Promise<Browser> => {
  const require = createRequire(WORK);
  const { chromium } = require('playwright-core') as {
    chromium: { launch(options: { args: string[] }): Promise<Browser> };
  };
  return chromium.launch({ args });
};

export const readText = (path: string) => readFileSync(path, 'utf8');
