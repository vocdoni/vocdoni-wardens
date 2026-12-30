// Output only its owner may read: the populate script writes voter and organizer seeds.
import { chmod, mkdir, writeFile } from 'node:fs/promises';

/** Creates `dir` (and its parents) and makes it 0700, also when it already existed. */
export const privateDir = async dir => {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await chmod(dir, 0o700);
};

/** Writes `path` as 0600; a file left by an earlier run is tightened before it is rewritten. */
export const writePrivate = async (path, text) => {
  await chmod(path, 0o600).catch(e => {
    if (e.code !== 'ENOENT') throw e;
  });
  await writeFile(path, text, { mode: 0o600 });
};
