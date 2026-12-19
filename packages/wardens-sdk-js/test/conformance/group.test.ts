/**
 * The group vectors of `wardens-sdk` (`tests/group_vectors.rs` writes
 * `test/fixtures/group-vectors.json`), reproduced through the shipped WASM: the manifest's roll,
 * group id and digest, the shard rule, an amendment, a transcript, and the v2 descriptions each
 * reader accepts or refuses alike (S2 AC1, AC2).
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { metadataLayout } from '../../src';
import type { Runtime } from '../../src/runtime/runtime';
import { hexToBytes } from '../../src/utils/hex';
import { REAL } from '../helpers/runtimeEnv';
import { realRuntime } from './support';

interface Vectors {
  manifest: {
    canonicalHex: string;
    commonDigest: string;
    roll: string;
    groupId: string;
    groupNonce: string;
    manifestDigest: string;
    shardOf: { voterId: string; shard: number }[];
  };
  amend: { canonicalHex: string };
  transcript: { manifestDigest: string; records: unknown[]; digest: string };
  metadataV2: { name: string; doc: string; ok: boolean }[];
}

const v = JSON.parse(
  readFileSync(fileURLToPath(new URL('../fixtures/group-vectors.json', import.meta.url)), 'utf8')
) as Vectors;

describe.skipIf(!REAL)('group vectors', () => {
  let runtime: Runtime;
  beforeAll(() => {
    runtime = realRuntime();
  });
  afterAll(() => runtime?.destroy());

  it('a manifest commits to its roll, group id and digest', async () => {
    const out = JSON.parse(
      await runtime.call('group_manifest_check', [hexToBytes(v.manifest.canonicalHex), false])
    ) as Record<string, unknown>;
    expect(out).toMatchObject({
      groupId: v.manifest.groupId,
      roll: v.manifest.roll,
      commonDigest: v.manifest.commonDigest,
      manifestDigest: v.manifest.manifestDigest,
      shards: 2,
      rollSize: '2500',
    });
    const trailing = new Uint8Array([...hexToBytes(v.manifest.canonicalHex), 0]);
    await expect(runtime.call('group_manifest_check', [trailing, false])).rejects.toThrow();
  });

  it('the shard rule gives the same shard as Rust', async () => {
    // The organizer key sits in the manifest after version, group id, nonce and its length.
    const canonical = hexToBytes(v.manifest.canonicalHex);
    const pk = canonical.slice(1 + 32 + 32 + 4, 1 + 32 + 32 + 4 + 1952);
    const pkHex = [...pk].map(b => b.toString(16).padStart(2, '0')).join('');
    for (const s of v.manifest.shardOf) {
      expect(
        await runtime.call('group_shard_of', [pkHex, v.manifest.groupNonce, s.voterId, 2])
      ).toBe(s.shard);
    }
  });

  it('decodes the amendment and hashes the transcript', async () => {
    const a = JSON.parse(
      await runtime.call('group_amend_decode', [hexToBytes(v.amend.canonicalHex), false])
    ) as Record<string, unknown>;
    expect(a).toMatchObject({ index: 1, attempt: 1, cause: 'failed', prevState: 7 });
    expect(
      await runtime.call('group_transcript_hex', [
        v.transcript.manifestDigest,
        JSON.stringify(v.transcript.records),
      ])
    ).toBe(v.transcript.digest);
  });

  it('accepts and refuses the v2 descriptions as Rust does', async () => {
    for (const d of v.metadataV2) {
      const ok = await metadataLayout(new TextEncoder().encode(d.doc), { runtime }).then(
        () => true,
        () => false
      );
      expect([d.name, ok]).toEqual([d.name, d.ok]);
    }
  });
});
