import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  BODIES_NOT_BOUND_BY_FREEZE,
  NO_BALLOT_POLICY,
  PROOFS_COUNTED_ONLY,
  RECEIPT_PARAMS_MISMATCH,
  isNoBallotPolicy,
  isReceiptParamsMismatch,
  type Report,
} from '../../../src';
import { parseProgress, parseReport, type ReportContext } from '../../../src/verifier/report';
import type { Runtime } from '../../../src/runtime/runtime';
import { realRuntime } from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';
import { VERIFIED } from '../../helpers/verifiedFixture';

const crate = path.resolve(__dirname, '../../../../../crates/wardens-sdk-wasm');
const read = (file: string) => readFileSync(file, 'utf8');

/** The declaration of `name` (an interface or a type alias), comments and punctuation dropped. */
const declaration = (source: string, name: string) => {
  const m = new RegExp(`export (interface|type) ${name}\\b`).exec(source);
  if (!m) throw new Error(`no ${name}`);
  let text = source.slice(m.index);
  if (m[1] === 'interface') {
    text = text.slice(0, text.indexOf('\n}') + 2);
  } else {
    text = text.slice(0, text.indexOf(';'));
  }
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/.*$/gm, '')
    .replace(/"/g, "'")
    .replace(/[;\s]/g, '')
    .replace(/:\|/g, ':'); // a union's leading bar is formatting only
};

const TS_TYPES = (() => {
  const js = read(path.join(crate, 'src/js.rs'));
  const start = js.indexOf('const TS_TYPES: &str = r#"');
  return js.slice(start, js.indexOf('"#;', start));
})();

const hex = (byte: string) => byte.repeat(32);
const context: ReportContext = {
  hubUrl: 'http://hub.test:8700',
  electionId: hex('aa'),
  checkKind: 'full',
  trustSource: 'user',
  trustListSha256: hex('cc'),
  receipt: { pkgDigest: hex('00'), pinned: false },
};

/** A report as `the_report_json_has_the_spec_keys` (crates/wardens-sdk-wasm/tests) asserts it. */
const specReport = {
  verdict: 'verified',
  hubUrl: null,
  electionId: hex('aa'),
  paramsDigest: hex('11'),
  manifestHead: hex('22'),
  state: 'finished',
  tally: ['3', '76861433640456465'],
  consistency: 'noCrossCheck',
  excludedCount: 0,
  partials: 3,
  countedCount: 7,
  checkKind: 'full',
  ballotProofsChecked: false,
  bodiesBoundByFreeze: true,
  warnings: ['ballot proofs not checked'],
  receipt: {
    pkgDigest: hex('00'),
    logged: false,
    batchNo: null,
    position: null,
    voterId: null,
    finalForVoter: false,
    excluded: false,
    counted: false,
    pinned: false,
    countedIndex: null,
    countedTotal: null,
  },
  trustSource: 'user',
  trustListSha256: hex('cc'),
  bytesReceived: 0,
  error: null,
  errorCode: null,
};

describe('the report contract with the wasm crate', () => {
  it("declares the crate's Report, ReceiptReport and Progress", () => {
    const ours = read(path.resolve(__dirname, '../../../src/runtime/wasmTypes.ts'));
    for (const name of [
      'Verdict',
      'CheckKind',
      'TrustSource',
      'ReceiptReport',
      'Report',
      'Progress',
    ]) {
      expect([name, declaration(ours, name)]).toEqual([name, declaration(TS_TYPES, name)]);
    }
  });

  it('parses the JSON of the crate test that pins the spec keys', () => {
    const rust = read(path.join(crate, 'tests/fixtures.rs'));
    const test = rust.slice(rust.indexOf('fn the_report_json_has_the_spec_keys'));
    const keys = [...test.slice(test.indexOf('['), test.indexOf(']')).matchAll(/"(\w+)"/g)].map(
      m => m[1]
    );
    expect(keys).toEqual(Object.keys(specReport).sort());
    expect(Object.keys(specReport.receipt)).toHaveLength(11);

    const report = parseReport(specReport, context);
    expect(report).toEqual({ ...specReport, hubUrl: context.hubUrl });
    expect(Object.keys(report).sort()).toEqual(keys);
    // The SDK copies what it returns: the caller cannot reach the verifier's object.
    expect(report.receipt).not.toBe(specReport.receipt);
    expect(report.tally).not.toBe(specReport.tally);
  });

  it('parses progress in the crate shape only', () => {
    const p = { phase: 'revisit', batchesDone: 0, batchesTotal: 2, proofsChecked: 5 };
    expect(parseProgress(p)).toEqual(p);
    expect(parseProgress(JSON.stringify(p))).toEqual(p);
    expect(parseProgress({ ...p, phase: 'log' })).toBeNull();
    expect(parseProgress({ batchesDone: 1, batchesTotal: null, bytesReceived: 10 })).toBeNull();
    expect(parseProgress({ ...p, batchesTotal: -1 })).toBeNull();
  });

  it("keeps the crate's warning texts", () => {
    const rs = read(path.join(crate, 'src/report.rs'));
    for (const [name, text] of [
      ['PROOFS_COUNTED_ONLY', PROOFS_COUNTED_ONLY],
      ['BODIES_NOT_BOUND', BODIES_NOT_BOUND_BY_FREEZE],
    ]) {
      expect(rs).toContain(`pub const ${name}: &str = "${text}";`);
    }
  });

  it('parses_bodies_bound_by_freeze_and_new_reasons', () => {
    const unbound = {
      ...specReport,
      bodiesBoundByFreeze: false,
      warnings: ['ballot proofs not checked', BODIES_NOT_BOUND_BY_FREEZE],
    };
    const legacy = parseReport(unbound, context);
    expect(legacy.bodiesBoundByFreeze).toBe(false);
    expect(legacy.warnings).toContain('bodies not bound by the freeze');
    expect(
      parseReport({ ...specReport, bodiesBoundByFreeze: null }, context).bodiesBoundByFreeze
    ).toBeNull();
    // The field is required and a boolean or null.
    const without: Partial<typeof specReport> = { ...specReport };
    delete without.bodiesBoundByFreeze;
    expect(parseReport(without, context).error).toContain('bodiesBoundByFreeze');
    expect(parseReport({ ...specReport, bodiesBoundByFreeze: 'no' }, context).error).toContain(
      'bodiesBoundByFreeze'
    );

    for (const errorCode of ['body_missing', 'substituted', 'complaint_missing']) {
      const r = parseReport(
        { ...specReport, verdict: 'incomplete', receipt: null, error: 'a body', errorCode },
        context
      );
      expect(r.errorCode).toBe(errorCode);
      expect(r.verdict).toBe('incomplete');
    }
    const p = { phase: 'proofs', batchesDone: 3, batchesTotal: 7, proofsChecked: 3 };
    expect(parseProgress(p)).toEqual(p);
  });

  it('keeps a receipt that does not match the election incomplete, and bounds the error', () => {
    const mismatch = parseReport(
      {
        ...specReport,
        verdict: 'incomplete',
        receipt: null,
        error: "the receipt's params are not the params the trusted wardens signed",
        errorCode: RECEIPT_PARAMS_MISMATCH,
      },
      context
    );
    expect(mismatch.verdict).toBe('incomplete');
    expect(isReceiptParamsMismatch(mismatch)).toBe(true);
    // Only an incomplete run is read this way; any other verdict stands as it is.
    expect(isReceiptParamsMismatch({ ...mismatch, verdict: 'refuted' })).toBe(false);
    expect(isReceiptParamsMismatch({ ...mismatch, errorCode: null })).toBe(false);
    // Any other code is not this crate's report.
    expect(parseReport({ ...specReport, errorCode: 'other' }, context).error).toContain(
      'errorCode'
    );

    // A verified run without its proofs says so even when the module did not.
    expect(parseReport({ ...specReport, warnings: [] }, context).warnings).toEqual([
      'ballot proofs not checked',
    ]);
    expect(
      parseReport({ ...specReport, verdict: 'refuted', warnings: [] }, context).warnings
    ).toEqual([]);

    const long = parseReport(
      { ...specReport, verdict: 'incomplete', error: 'é'.repeat(5000) },
      context
    );
    expect(long.error).toBe('é'.repeat(2048));
  });

  it('reads a proof-checking run on an election without a ballot policy by its code', () => {
    const noPolicy = parseReport(
      {
        ...specReport,
        verdict: 'incomplete',
        checkKind: 'fullWithProofs',
        tally: null,
        countedCount: null,
        warnings: [],
        receipt: null,
        error: 'ballot proofs not checked: the hub serves no ballot policy for this election',
        errorCode: NO_BALLOT_POLICY,
      },
      { ...context, checkKind: 'fullWithProofs', receipt: null }
    );
    expect(noPolicy).toMatchObject({ verdict: 'incomplete', errorCode: 'no_ballot_policy' });
    expect(isNoBallotPolicy(noPolicy)).toBe(true);
    // The code, not the text, decides; and only on an incomplete run.
    expect(isNoBallotPolicy({ ...noPolicy, errorCode: null })).toBe(false);
    expect(isNoBallotPolicy({ ...noPolicy, verdict: 'refuted' })).toBe(false);
    expect(isReceiptParamsMismatch(noPolicy)).toBe(false);
  });

  it('carries the size of the counted set the check rebuilt', () => {
    expect(parseReport(specReport, context).countedCount).toBe(7);
    expect(parseReport({ ...specReport, countedCount: null }, context).countedCount).toBeNull();
    expect(parseReport({ ...specReport, countedCount: -1 }, context).error).toContain(
      'countedCount'
    );
  });
});

describe.skipIf(!REAL)('the report of the real verifier', () => {
  let runtime: Runtime;
  beforeAll(() => {
    runtime = realRuntime();
  });
  afterAll(() => runtime.destroy());

  const transcript = readFileSync(path.join(crate, 'tests/fixtures/verified.transcript'));
  const run = async (receipt: string, pinned: boolean): Promise<Report> => {
    const sha = JSON.parse(await runtime.call('trusted_describe', [VERIFIED.trusted])) as {
      sha256: string;
    };
    const raw = await runtime.verify('verify_election_bytes', [
      new Uint8Array(transcript),
      VERIFIED.electionId,
      VERIFIED.trusted,
      'user',
      false,
      receipt,
      pinned ? VERIFIED.paramsHex : null,
    ]);
    return parseReport(raw, {
      hubUrl: 'transcript',
      electionId: VERIFIED.electionId,
      checkKind: 'full',
      trustSource: 'user',
      trustListSha256: sha.sha256,
      receipt: { pkgDigest: receipt, pinned },
    });
  };

  it('parses a verified transcript to verified, with the receipt fate', async () => {
    const counted = await run(VERIFIED.counted, true);
    expect(counted).toMatchObject({
      verdict: 'verified',
      warnings: ['ballot proofs not checked'],
      state: 'finished',
      tally: ['13'],
      checkKind: 'full',
      error: null,
      receipt: { counted: true, finalForVoter: true, logged: true, pinned: true, batchNo: 1 },
    });
    expect(typeof counted.partials).toBe('number');
    expect(counted.countedCount).toBeGreaterThan(0);
    const superseded = await run(VERIFIED.superseded, false);
    expect(superseded).toMatchObject({
      verdict: 'verified',
      receipt: { counted: false, finalForVoter: false, logged: true, pinned: false, batchNo: 0 },
    });
  });
});
