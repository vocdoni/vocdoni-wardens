// node --test scripts/lib: the populate script's output stays its owner's under a umask of 022.
import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { privateDir, writePrivate } from './private-files.mjs';

const mode = async path => (await stat(path)).mode & 0o777;

test('a new and an existing output dir and their files are the owner\'s only', async () => {
  const before = process.umask(0o022);
  const root = await mkdtemp(join(tmpdir(), 'private-files-'));
  try {
    const fresh = join(root, 'fresh', 'out');
    await privateDir(fresh);
    assert.equal(await mode(fresh), 0o700);
    await writePrivate(join(fresh, 'seed.hex'), 'ab');
    assert.equal(await mode(join(fresh, 'seed.hex')), 0o600);
    assert.equal(await readFile(join(fresh, 'seed.hex'), 'utf8'), 'ab');

    // A dir and a file left world-readable by an earlier run are tightened.
    const old = join(root, 'old');
    await mkdir(old);
    await chmod(old, 0o755);
    await writeFile(join(old, 'links.txt'), 'x', { mode: 0o644 });
    await privateDir(old);
    await writePrivate(join(old, 'links.txt'), 'y');
    assert.equal(await mode(old), 0o700);
    assert.equal(await mode(join(old, 'links.txt')), 0o600);
    assert.equal(await readFile(join(old, 'links.txt'), 'utf8'), 'y');
  } finally {
    process.umask(before);
    await rm(root, { recursive: true, force: true });
  }
});
