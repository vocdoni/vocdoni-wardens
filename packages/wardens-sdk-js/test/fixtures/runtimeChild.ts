/**
 * A child process with one runtime and nothing else alive: `pending` prints `done` only if the
 * process waits for its worker's call; `idle` must let the process exit after one call.
 * Usage: node child.mjs <pending|idle> <worker.mjs> <module.wasm> <fake|real>
 */
import { Worker } from 'node:worker_threads';
import { createRuntime } from '../../src/runtime/create';
import type { Runtime } from '../../src/runtime/runtime';

const [action, workerPath, wasm, glue] = process.argv.slice(2);
const runtime = createRuntime({ wasm, workerFactory: () => new Worker(workerPath) }) as Runtime;

const pending = (): Promise<unknown> =>
  glue === 'fake'
    ? runtime.verify('verify_election', [
        'http://fake/?sleep=1500',
        'id',
        'list',
        'user',
        false,
        null,
        null,
      ])
    : runtime.call('self_test', []);

if (action === 'pending') {
  // Started from a timer, with no await at top level: the worker is all that keeps Node alive.
  void runtime.call('versions', []).then(() => {
    setTimeout(() => {
      void pending().then(result => process.stdout.write(`done ${typeof result}\n`));
    }, 50);
  });
} else {
  void runtime.call('versions', []).then(() => process.stdout.write('idle\n'));
}
