/**
 * Against live hubs, e.g. the docker test network. Skipped unless HUB_URL is set.
 *
 *   HUB_URL            a hub's base URL (required)
 *   ELECTION_ID        an election on it; default: the newest finished one
 *   TRUSTED_LIST       path of the trusted-wardens list of that hub, for the verifier
 *   EXPECTED_TALLY     comma-separated tally the verifier must report, e.g. `5,3`
 *   RECEIPT_FILE       path of a receipt file of a verified election, for the light check
 *
 * The checks run on the wasm/ build (scripts/sdk-wasm-build.sh production), in an inline runtime.
 */
import { readFile } from 'node:fs/promises';
import {
  BALLOT_PROOFS_NOT_CHECKED,
  WardensSDK,
  createRuntime,
  isDecimalString,
  parseReceipt,
} from '../../src';
import { REAL, REAL_WASM } from '../helpers/runtimeEnv';

const { HUB_URL, ELECTION_ID, TRUSTED_LIST, EXPECTED_TALLY, RECEIPT_FILE } = process.env;
const canVerify = Boolean(HUB_URL && TRUSTED_LIST && REAL);
const runtime = createRuntime({ inline: true, wasm: REAL_WASM });

const newSdk = async () => {
  const sdk = new WardensSDK({
    hubUrl: HUB_URL as string,
    trustedWardens: TRUSTED_LIST ? await readFile(TRUSTED_LIST, 'utf8') : undefined,
    runtime,
  });
  await sdk.init();
  return sdk;
};

const finishedElection = async (sdk: WardensSDK) => {
  if (ELECTION_ID) return ELECTION_ID;
  const { elections } = await sdk.api.elections.list({ state: 'finished', limit: 1 });
  if (elections.length === 0) throw new Error('the hub has no finished election');
  return elections[0].electionId;
};

describe.skipIf(!HUB_URL)('a live hub', () => {
  it('serves info, elections, batches, ballots and the result', async () => {
    const sdk = await newSdk();
    const info = await sdk.api.info();
    expect(info.hubSchemaVersion).toBeGreaterThan(0);

    const id = await finishedElection(sdk);
    const election = await sdk.api.elections.get(id);
    expect(election.electionId).toBe(id);
    expect(isDecimalString(election.maxValue)).toBe(true);

    const { batches, pagination } = await sdk.api.elections.batches(id, { limit: 100 });
    expect(pagination.totalItems).toBe(election.batchCount);
    let ballots = 0;
    for (const batch of batches) {
      const page = await sdk.api.elections.batchBallots(id, batch.batchNo, { limit: 100 });
      ballots += page.ballots.length;
      for (const b of page.ballots.slice(0, 1)) {
        const one = await sdk.api.elections.ballot(id, b.pkgDigest);
        expect(one).toMatchObject({ status: 'logged', batchNo: batch.batchNo });
      }
    }
    expect(ballots).toBe(election.ballotCount);

    const result = await sdk.api.elections.result(id);
    expect(result.tally?.every(isDecimalString)).toBe(true);
    const hits = await sdk.api.search(id);
    expect(hits).toContainEqual({ type: 'election', electionId: id });
    await expect(sdk.api.elections.get('00'.repeat(32))).rejects.toMatchObject({ apiCode: 4040 });
  });

  it.skipIf(!canVerify)('verifies the election with the wasm verifier', async () => {
    const sdk = await newSdk();
    const id = await finishedElection(sdk);
    const report = await sdk.verifyElection(id);
    expect(report).toMatchObject({ verdict: 'verified', trustSource: 'user', error: null });
    // Without proof checking the report says so.
    expect(report.warnings).toContain(BALLOT_PROOFS_NOT_CHECKED);
    const hubResult = await sdk.api.elections.result(id);
    expect(report.tally).toEqual(hubResult.tally);
    if (EXPECTED_TALLY) expect(report.tally).toEqual(EXPECTED_TALLY.split(','));
  });

  it.skipIf(!canVerify || !RECEIPT_FILE)('checks a receipt with the light check', async () => {
    const sdk = await newSdk();
    const receipt = await parseReceipt(await readFile(RECEIPT_FILE as string, 'utf8'), { runtime });
    const report = await sdk.checkReceipt(receipt);
    expect(report).toMatchObject({ verdict: 'verified', checkKind: 'light' });
    expect(report.receipt?.counted).toBe(true);
  });
});
