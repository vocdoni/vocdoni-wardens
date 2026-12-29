import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import {
  CACHE,
  FAKE_CHILD,
  FAKE_WASM,
  FAKE_WORKER,
  REAL,
  REAL_CHILD,
  REAL_WASM,
  REAL_WORKER,
} from '../../helpers/runtimeEnv';

interface Outcome {
  code: number | null;
  stdout: string;
  stderr: string;
  ms: number;
  killed: boolean;
}

// Runs a child to its end, or kills it after `limitMs`: a runtime that holds Node alive.
const run = (args: string[], limitMs: number): Promise<Outcome> =>
  new Promise(resolve => {
    const started = Date.now();
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let killed = false;
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    const timer = setTimeout(() => {
      killed = true;
      child.kill('SIGKILL');
    }, limitMs);
    child.on('exit', code => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr, ms: Date.now() - started, killed });
    });
  });

const FAKE_WASM_FILE = `${CACHE}fake.wasm`;

describe('a Node process with a runtime', () => {
  beforeAll(() => writeFileSync(FAKE_WASM_FILE, FAKE_WASM));

  it('stays alive while a worker call is pending, though nothing else holds it', async () => {
    const out = await run([FAKE_CHILD, 'pending', FAKE_WORKER, FAKE_WASM_FILE, 'fake'], 20_000);
    expect(out).toMatchObject({ code: 0, killed: false, stderr: '' });
    expect(out.stdout).toBe('done object\n');
    expect(out.ms).toBeGreaterThanOrEqual(1500);
  });

  it('exits on its own once the runtime is idle, without destroy()', async () => {
    const out = await run([FAKE_CHILD, 'idle', FAKE_WORKER, FAKE_WASM_FILE, 'fake'], 10_000);
    expect(out).toMatchObject({ code: 0, killed: false, stdout: 'idle\n', stderr: '' });
  });

  describe.skipIf(!REAL)('with the real WASM', () => {
    it('completes a pending self test', async () => {
      const out = await run([REAL_CHILD, 'pending', REAL_WORKER, REAL_WASM, 'real'], 60_000);
      expect(out).toMatchObject({ code: 0, killed: false, stdout: 'done string\n', stderr: '' });
    });

    it('exits once idle', async () => {
      const out = await run([REAL_CHILD, 'idle', REAL_WORKER, REAL_WASM, 'real'], 30_000);
      expect(out).toMatchObject({ code: 0, killed: false, stdout: 'idle\n', stderr: '' });
    });
  });
});
