// Node smoke run of the wasm package on the recorded verified election: node smoke.mjs <pkg .js>
// Checks the pinned full check, the policy binding up to the missing proofs, the self test, no
// test hook, and what only the glue does: plain-object errors, a seed zeroed, an exported seed.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [pkgPath] = process.argv.slice(2);
if (!pkgPath) {
  console.error('usage: node smoke.mjs <wasm-bindgen nodejs pkg .js>');
  process.exit(2);
}
const sdk = createRequire(import.meta.url)(pkgPath);
const { verify_election_bytes } = sdk;
const dir = join(dirname(fileURLToPath(import.meta.url)), 'tests', 'fixtures');
const transcript = readFileSync(join(dir, 'verified.transcript'));
const meta = JSON.parse(readFileSync(join(dir, 'verified.json'), 'utf8'));

const full = await verify_election_bytes(transcript, meta.electionId, meta.trusted, 'user', false, meta.counted, meta.paramsHex);
const proofs = await verify_election_bytes(transcript, meta.electionId, meta.trusted, 'user', true, null, null);
const noList = await verify_election_bytes(transcript, meta.electionId, '', 'user', false, null, null);
const hubWithList = await verify_election_bytes(transcript, meta.electionId, meta.trusted, 'hub', false, null, null);
console.log(JSON.stringify({ full, proofs: proofs.verdict, noList: noList.verdict, hubWithList: hubWithList.verdict }));

const thrown = (f) => {
  try {
    f();
  } catch (e) {
    return e;
  }
  return null;
};
const empty = thrown(() => sdk.trusted_parse(''));
const set = sdk.trusted_parse(meta.trusted);
const described = JSON.parse(set.describe());
const seed = new Uint8Array(32).fill(0x10);
const key = sdk.key_from_seed(seed, true);
const exported = key.export_seed();
const pk = key.public_key();
key.destroy();
const destroyed = thrown(() => key.public_key());
const locked = sdk.key_generate(false);
const notExtractable = thrown(() => locked.export_seed());
locked.free();
const versions = JSON.parse(sdk.versions());
const credReq = JSON.parse(sdk.credential_signing(meta.electionId, '11'.repeat(32), 1n));
const zeroWeight = thrown(() => sdk.credential_signing(meta.electionId, '11'.repeat(32), 0n));

const checks = [
  full.verdict === 'verified',
  JSON.stringify(full.tally) === JSON.stringify(meta.tally),
  full.receipt?.counted === true && full.receipt?.pinned === true,
  JSON.stringify(full.warnings) === JSON.stringify(['ballot proofs not checked']) && typeof full.trustListSha256 === 'string',
  proofs.verdict === 'incomplete' && proofs.checkKind === 'fullWithProofs',
  (proofs.error ?? '').includes('not in transcript'),
  noList.verdict === 'incomplete',
  hubWithList.verdict === 'incomplete' && hubWithList.trustListSha256 === null,
  sdk.self_test() === 'ok',
  empty?.kind === 'trustAnchor' && empty?.reason === 'empty' && !(empty instanceof Error),
  described.count === 3 && /^[0-9a-f]{64}$/.test(described.sha256),
  seed.every((b) => b === 0),
  exported.length === 32 && exported.every((b) => b === 0x10),
  pk.length === 1952,
  destroyed?.kind === 'signer' && destroyed?.reason === 'destroyed',
  notExtractable?.reason === 'not_extractable',
  versions.errorCodes.includes('ProtocolVersion') && versions.admissionErrors.at(-1) === 'VoterRateLimited',
  // The shipped build has the voter exports and no test hook (AC2).
  typeof sdk.ballot_prepare === 'function' && !('ballot_prepare_verified' in sdk) && !('envelope_ciphertexts' in sdk),
  credReq.purpose === 'csp-credential' && credReq.body.length === 144,
  zeroWeight?.kind === 'invalidInput' && zeroWeight?.reason === 'weight',
];
if (!checks.every(Boolean)) {
  console.error('smoke checks failed:', checks);
  process.exit(1);
}
