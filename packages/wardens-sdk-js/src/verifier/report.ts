import { isDecimalString } from '../utils/decimal';
import {
  VERDICTS,
  type CheckKind,
  type CheckReceiptRequest,
  type ReportPartial,
  type ReportReceipt,
  type VerificationProgress,
  type VerificationReport,
  type Verdict,
  type VerifyElectionRequest,
} from './types';

type Loose = Record<string, unknown>;

const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null);

// wasm-bindgen hands back a JSON string, a plain object, or a Map for a serde map.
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

const decimals = (v: unknown): string[] | null | undefined => {
  if (v === null || v === undefined) return null;
  return Array.isArray(v) && v.every(isDecimalString) ? v : undefined;
};

/** What a report that this SDK builds itself needs to know about the run. */
export interface ReportContext {
  hubUrl: string;
  electionId: string;
  checkKind: CheckKind;
  trustSource: VerificationReport['trustSource'];
  trustListSha256: string | null;
}

/** The context of a request, for the reports the SDK builds without the verifier's help. */
export const contextOf = (
  request: VerifyElectionRequest | CheckReceiptRequest,
  trustListSha256: string | null
): ReportContext => ({
  hubUrl: request.hubUrl,
  electionId: request.electionId,
  checkKind:
    'expectedParamsHex' in request
      ? 'light'
      : request.checkBallotProofs
        ? 'fullWithProofs'
        : 'full',
  trustSource: request.trustSource,
  trustListSha256,
});

/**
 * A report for an outcome the verifier cannot report itself: a cancelled run, a wasm trap, a
 * verifier that failed to load. Only ever `incomplete` or `cancelled`, so it claims nothing.
 */
export const localReport = (
  verdict: Extract<Verdict, 'incomplete' | 'cancelled'>,
  context: ReportContext,
  error: string | null
): VerificationReport => ({
  verdict,
  ...context,
  paramsDigest: null,
  manifestHead: null,
  state: null,
  tally: null,
  consistency: null,
  excludedCount: null,
  partials: null,
  ballotProofsChecked: false,
  receipt: null,
  bytesReceived: 0,
  error,
});

const partialsOf = (v: unknown): ReportPartial[] | null | undefined => {
  if (v === null || v === undefined) return null;
  if (!Array.isArray(v)) return undefined;
  const out: ReportPartial[] = [];
  for (const item of v) {
    const p = toObject(item);
    const index = num(p?.index);
    const sums = decimals(p?.sums);
    if (index === null || !sums) return undefined;
    out.push({ index, sums });
  }
  return out;
};

const receiptOf = (v: unknown): ReportReceipt | null | undefined => {
  if (v === null || v === undefined) return null;
  const r = toObject(v);
  const pkgDigest = str(r?.pkgDigest);
  if (!r || pkgDigest === null) return undefined;
  return {
    pkgDigest,
    logged: bool(r.logged),
    final: bool(r.final),
    excluded: bool(r.excluded),
    counted: bool(r.counted),
  };
};

/**
 * Turns what the wasm verifier returned into a {@link VerificationReport}. Anything that is not
 * a well-formed report becomes `incomplete`: a verdict is only ever taken from a typed field,
 * never guessed from text, and a tally that is not exact decimal strings is not shown.
 */
export const parseReport = (raw: unknown, context: ReportContext): VerificationReport => {
  const malformed = (what: string) =>
    localReport('incomplete', context, `the verifier returned a malformed report (${what})`);

  const r = toObject(raw);
  if (!r) return malformed('not an object');
  const verdict = r.verdict as Verdict;
  if (!VERDICTS.includes(verdict)) return malformed('verdict');
  const tally = decimals(r.tally);
  if (tally === undefined) return malformed('tally');
  const partials = partialsOf(r.partials);
  if (partials === undefined) return malformed('partials');
  const receipt = receiptOf(r.receipt);
  if (receipt === undefined) return malformed('receipt');
  const checkKind = r.checkKind as CheckKind;
  if (!['full', 'fullWithProofs', 'light'].includes(checkKind)) return malformed('checkKind');
  const trustSource = r.trustSource as VerificationReport['trustSource'];
  if (!['user', 'config', 'hub'].includes(trustSource)) return malformed('trustSource');
  // The run was asked with one trust source; a report naming another is not this run's.
  if (trustSource !== context.trustSource) return malformed('trustSource differs from the request');

  const electionId = str(r.electionId);
  if (electionId !== null && electionId.toLowerCase() !== context.electionId) {
    return malformed('electionId differs from the request');
  }

  return {
    verdict,
    hubUrl: context.hubUrl,
    electionId: context.electionId,
    paramsDigest: str(r.paramsDigest),
    manifestHead: str(r.manifestHead),
    state: str(r.state),
    tally,
    consistency: str(r.consistency),
    excludedCount: num(r.excludedCount),
    partials,
    checkKind,
    ballotProofsChecked: r.ballotProofsChecked === true,
    receipt,
    trustSource,
    trustListSha256: str(r.trustListSha256),
    bytesReceived: num(r.bytesReceived) ?? 0,
    error: str(r.error),
  };
};

/** Normalises a progress value from the verifier; `null` when it carries no batch count. */
export const parseProgress = (raw: unknown): VerificationProgress | null => {
  const p = toObject(raw);
  const batchesDone = num(p?.batchesDone);
  if (!p || batchesDone === null) return null;
  return {
    batchesDone,
    batchesTotal: num(p.batchesTotal),
    ballotsDone: num(p.ballotsDone),
    bytesReceived: num(p.bytesReceived),
    phase: str(p.phase),
  };
};
