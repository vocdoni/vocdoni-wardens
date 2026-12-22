import { isDecimalString } from '../utils/decimal';
import {
  CHECK_KINDS,
  VERDICTS,
  type CheckKind,
  type CheckReceiptRequest,
  type Progress,
  type ReceiptReport,
  type Report,
  type Verdict,
  type VerifyElectionRequest,
} from './types';

type Loose = Record<string, unknown>;
type Check = (v: unknown) => boolean;

// wasm-bindgen hands back a plain object; JSON text or a Map (a serde map) is read the same way.
const toObject = (raw: unknown): Loose | null => {
  let value = raw;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      return null;
    }
  }
  if (value instanceof Map) value = Object.fromEntries(value);
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Loose)
    : null;
};

const nullable =
  (check: Check): Check =>
  v =>
    v === null || check(v);
const isBool: Check = v => typeof v === 'boolean';
const isString: Check = v => typeof v === 'string';
const isCount: Check = v => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isHex32: Check = v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const isTally: Check = v => Array.isArray(v) && v.every(isDecimalString);
const isWarnings: Check = v => Array.isArray(v) && v.every(isString);
const oneOf =
  (...values: readonly unknown[]): Check =>
  v =>
    values.includes(v);

const RECEIPT_FIELDS: Record<keyof ReceiptReport, Check> = {
  pkgDigest: isHex32,
  logged: nullable(isBool),
  batchNo: nullable(isCount),
  position: nullable(isCount),
  voterId: nullable(isHex32),
  finalForVoter: nullable(isBool),
  excluded: nullable(isBool),
  counted: isBool,
  pinned: isBool,
  countedIndex: nullable(isCount),
  countedTotal: nullable(isCount),
};

const REPORT_FIELDS: Record<Exclude<keyof Report, 'receipt'>, Check> = {
  verdict: oneOf(...VERDICTS),
  hubUrl: nullable(isString),
  electionId: isString,
  paramsDigest: nullable(isHex32),
  manifestHead: nullable(isHex32),
  state: oneOf('finished', 'failed_inconsistent', null),
  tally: nullable(isTally),
  consistency: oneOf('consistent', 'noCrossCheck', null),
  excludedCount: nullable(isCount),
  partials: nullable(isCount),
  countedCount: nullable(isCount),
  checkKind: oneOf(...CHECK_KINDS),
  ballotProofsChecked: isBool,
  bodiesBoundByFreeze: nullable(isBool),
  warnings: isWarnings,
  trustSource: oneOf('user', 'config', 'hub'),
  trustListSha256: nullable(isHex32),
  bytesReceived: isCount,
  error: nullable(isString),
  errorCode: oneOf(
    'receipt_params_mismatch',
    'no_ballot_policy',
    'body_missing',
    'substituted',
    'complaint_missing',
    null
  ),
};

/**
 * The `errorCode` of a run whose receipt's params are not the election's signed params:
 * receipts are unsigned, so this is `incomplete`, never `refuted` (ruling R36).
 */
export const RECEIPT_PARAMS_MISMATCH = 'receipt_params_mismatch';

/** The `errorCode` of a proof-checking run on an election whose hub serves no ballot policy. */
export const NO_BALLOT_POLICY = 'no_ballot_policy';

/**
 * The warning of a full check that did not check the ballot proofs: every other check passed,
 * but the ballots' validity rests on the hub and the wardens that checked them.
 */
export const BALLOT_PROOFS_NOT_CHECKED = 'ballot proofs not checked';

/**
 * The warning of a full check with its ballot proofs: the proofs outside the counted set
 * (superseded, excluded) are not checked, and the hub may have deleted them.
 */
export const PROOFS_COUNTED_ONLY = 'proofs checked for the counted set only';

/**
 * The warning of a check on a freeze from before protocol 14, which does not bind the counted
 * bodies: the bodies' validity rests on the hub (`bodiesBoundByFreeze` is `false`).
 */
export const BODIES_NOT_BOUND_BY_FREEZE = 'bodies not bound by the freeze';

/** Whether the report is an `incomplete` run on a receipt that does not match the election. */
export const isReceiptParamsMismatch = (report: Pick<Report, 'verdict' | 'errorCode'>): boolean =>
  report.verdict === 'incomplete' && report.errorCode === RECEIPT_PARAMS_MISMATCH;

/** Whether the report is an `incomplete` proof-checking run that found no policy to check against. */
export const isNoBallotPolicy = (report: Pick<Report, 'verdict' | 'errorCode'>): boolean =>
  report.verdict === 'incomplete' && report.errorCode === NO_BALLOT_POLICY;

// The error can quote the hub; it is shown to readers, so it is bounded.
const MAX_ERROR_CHARS = 2048;

/** What the SDK asked of a run, which its report must match, and what a local report needs. */
export interface ReportContext {
  hubUrl: string;
  electionId: string;
  checkKind: CheckKind;
  trustSource: NonNullable<Report['trustSource']>;
  /** Of the list text the run was given; `null` for `hub`. */
  trustListSha256: string | null;
  /** The receipt the run was asked about, and whether its params were pinned. */
  receipt: { pkgDigest: string; pinned: boolean } | null;
}

/** The context of a request, for checking its report or building one without the verifier. */
export const contextOf = (
  request: VerifyElectionRequest | CheckReceiptRequest,
  trustListSha256: string | null
): ReportContext => {
  const light = 'pkgDigest' in request;
  return {
    hubUrl: request.hubUrl,
    electionId: request.electionId,
    checkKind: light ? 'light' : request.checkBallotProofs ? 'fullWithProofs' : 'full',
    trustSource: request.trustSource,
    trustListSha256,
    receipt: light
      ? { pkgDigest: request.pkgDigest, pinned: true }
      : request.receipt !== undefined
        ? { pkgDigest: request.receipt, pinned: request.expectedParamsHex !== undefined }
        : null,
  };
};

/**
 * A report for an outcome the verifier cannot report itself: a cancelled run, a trap, a module
 * that failed. Only ever `incomplete` or `cancelled`, so it claims nothing.
 */
export const localReport = (
  verdict: Extract<Verdict, 'incomplete' | 'cancelled'>,
  context: ReportContext,
  error: string | null
): Report => ({
  verdict,
  hubUrl: context.hubUrl,
  electionId: context.electionId,
  paramsDigest: null,
  manifestHead: null,
  state: null,
  tally: null,
  consistency: null,
  excludedCount: null,
  partials: null,
  countedCount: null,
  checkKind: context.checkKind,
  ballotProofsChecked: false,
  bodiesBoundByFreeze: null,
  warnings: [],
  receipt: null,
  trustSource: context.trustSource,
  trustListSha256: context.trustListSha256,
  bytesReceived: 0,
  error,
  errorCode: null,
});

const fields = <T>(r: Loose, schema: Record<string, Check>): T | string => {
  const out: Loose = {};
  for (const [key, check] of Object.entries(schema)) {
    if (!(key in r) || !check(r[key])) return key;
    out[key] = Array.isArray(r[key]) ? [...(r[key] as unknown[])] : r[key];
  }
  return out as T;
};

// A proof-checking run that found no policy to check against may report `full`; it is then
// never `verified` (see parseReport).
const kindAnswers = (asked: CheckKind, got: CheckKind) =>
  asked === 'fullWithProofs' ? got !== 'light' : asked === got;

/**
 * The wasm verifier's report, checked against the crate's types and against the request: the
 * same election, check kind, trust source, list fingerprint and receipt. Anything else becomes
 * `incomplete`; a verdict is only ever read from its typed field, never guessed from text.
 */
export const parseReport = (raw: unknown, context: ReportContext): Report => {
  const malformed = (what: string) =>
    localReport('incomplete', context, `the verifier returned a malformed report (${what})`);

  const r = toObject(raw);
  if (!r) return malformed('not an object');
  const report = fields<Omit<Report, 'receipt'>>(r, REPORT_FIELDS);
  if (typeof report === 'string') return malformed(report);

  let receipt: ReceiptReport | null = null;
  if (r.receipt !== null) {
    const rr = toObject(r.receipt);
    const parsed = rr ? fields<ReceiptReport>(rr, RECEIPT_FIELDS) : 'receipt';
    if (typeof parsed === 'string') return malformed(`receipt.${parsed}`);
    receipt = parsed;
  }

  if (report.electionId.toLowerCase() !== context.electionId) {
    return malformed('electionId differs from the request');
  }
  if (!kindAnswers(context.checkKind, report.checkKind)) {
    return malformed('checkKind differs from the request');
  }
  if (
    context.checkKind === 'fullWithProofs' &&
    report.verdict === 'verified' &&
    !report.ballotProofsChecked
  ) {
    return malformed('verified without the ballot proofs it was asked to check');
  }
  // A report naming another anchor than the one this run was given is not this run's.
  if (report.trustSource !== context.trustSource) {
    return malformed('trustSource differs from the request');
  }
  if (report.trustListSha256 !== context.trustListSha256) {
    return malformed('trustListSha256 differs from the request');
  }
  const asked = context.receipt;
  if (
    receipt &&
    (!asked || receipt.pkgDigest !== asked.pkgDigest || receipt.pinned !== asked.pinned)
  ) {
    return malformed('receipt differs from the request');
  }

  const error = report.error === null ? null : [...report.error].slice(0, MAX_ERROR_CHARS).join('');
  const warnings = report.warnings.map(w => [...w].slice(0, MAX_ERROR_CHARS).join(''));
  // A verdict that did not cover the ballot proofs always says so, whatever the module wrote.
  const unproven =
    report.verdict === 'verified' && report.checkKind !== 'light' && !report.ballotProofsChecked;
  if (unproven && !warnings.some(w => w.startsWith(BALLOT_PROOFS_NOT_CHECKED))) {
    warnings.push(BALLOT_PROOFS_NOT_CHECKED);
  }
  return {
    ...report,
    hubUrl: context.hubUrl,
    electionId: context.electionId,
    receipt,
    error,
    warnings,
  };
};

/** A progress value from the verifier; `null` when it is not one. */
export const parseProgress = (raw: unknown): Progress | null => {
  const p = toObject(raw);
  if (!p || !oneOf('batches', 'revisit', 'proofs')(p.phase)) return null;
  const { batchesDone, batchesTotal, proofsChecked } = p;
  if (![batchesDone, batchesTotal, proofsChecked].every(isCount)) return null;
  return {
    phase: p.phase as Progress['phase'],
    batchesDone: batchesDone as number,
    batchesTotal: batchesTotal as number,
    proofsChecked: proofsChecked as number,
  };
};
