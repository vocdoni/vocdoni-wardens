// Node smoke run of the verifier's wasm package on the recorded verified election:
//   node smoke.mjs <wasm-bindgen nodejs pkg .js>
// Exits non-zero unless the full check verifies with the recorded tally and receipt, and the
// proof check binds the policy, then stops on the ballot proofs the fixture does not hold.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [pkgPath] = process.argv.slice(2);
if (!pkgPath) {
  console.error('usage: node smoke.mjs <wasm-bindgen nodejs pkg .js>');
  process.exit(2);
}
const { verify_election_bytes } = createRequire(import.meta.url)(pkgPath);
const dir = join(dirname(fileURLToPath(import.meta.url)), 'tests', 'fixtures');
const transcript = readFileSync(join(dir, 'verified.transcript'));
const meta = JSON.parse(readFileSync(join(dir, 'verified.json'), 'utf8'));

const full = await verify_election_bytes(transcript, meta.electionId, meta.trusted, 'user', false, meta.counted);
const proofs = await verify_election_bytes(transcript, meta.electionId, meta.trusted, 'user', true, null);
const noList = await verify_election_bytes(transcript, meta.electionId, '', 'user', false, null);
console.log(JSON.stringify({ full, proofs: proofs.verdict, noList: noList.verdict }));
const checks = [
  full.verdict === 'verified',
  JSON.stringify(full.tally) === JSON.stringify(meta.tally),
  full.receipt?.counted === true,
  proofs.verdict === 'incomplete' && proofs.checkKind === 'fullWithProofs',
  (proofs.error ?? '').includes('not in transcript'),
  noList.verdict === 'incomplete',
];
if (!checks.every(Boolean)) {
  console.error('smoke checks failed:', checks);
  process.exit(1);
}
