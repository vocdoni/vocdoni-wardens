import {
  ADMISSION_ERROR_CODES,
  BallotError,
  BallotRuleError,
  BallotSubmissionError,
  ConfigError,
  ElectionSubmissionError,
  ExplorerApiError,
  HubApiError,
  HubDecodeError,
  HubError,
  HubHttpError,
  HubNetworkError,
  HubResponseTooLargeError,
  InvalidInputError,
  NotInitializedError,
  ReceiptError,
  TrustAnchorError,
  TrustListError,
  VerificationError,
  WaitTimeoutError,
  WardensError,
  hasHubErrorCode,
} from '../../../src';
import { ID_A, ID_B } from '../../helpers/fakeHub';

const receipt = { electionId: ID_A, pkgDigest: ID_B, paramsHex: 'aa' };

describe('errors', () => {
  it('maps every admission code to BallotError, retryable only for QuarantineFull', () => {
    for (const code of ADMISSION_ERROR_CODES) {
      const err = new BallotError(code);
      expect(err).toMatchObject({ code: 'BALLOT', reason: code });
      expect(err.retryable).toBe(code === 'QuarantineFull');
    }
    expect(new BallotError('CastAtBehind', { min: 7 }).min).toBe(7);
    expect(new BallotError('rejected', { rejectedBy: 2 }).retryable).toBe(false);
  });

  it('marks retryable exactly the Rust set plus QuarantineFull and explorer 5030', () => {
    expect(new HubNetworkError('/v1/x', false).retryable).toBe(true);
    expect(new HubHttpError('/v1/x', 503, '').retryable).toBe(true);
    expect(new HubHttpError('/v1/x', 501, '').retryable).toBe(false);
    expect(new HubResponseTooLargeError('/v1/x', 1).retryable).toBe(false);
    expect(new HubDecodeError('/v1/x', 'bad').retryable).toBe(false);
    expect(new ExplorerApiError({ apiCode: 5030, status: 503, detail: '' }).retryable).toBe(true);
    expect(new ExplorerApiError({ apiCode: 5000, status: 500, detail: '' }).retryable).toBe(false);
    expect(new VerificationError('bad_signature', '').retryable).toBe(false);
  });

  it('gives a submission error the flag of its cause', () => {
    const busy = new HubApiError({ route: '/v1/x', status: 503, hubCode: 'Busy', detail: '' });
    const lost = new BallotSubmissionError({
      receipt,
      castAt: 1,
      recast: false,
      outcome: 'unknown',
      cause: busy,
    });
    expect(lost).toMatchObject({ retryable: true, cause: busy, receipt, outcome: 'unknown' });
    const aborted = new ElectionSubmissionError({
      electionId: ID_A,
      paramsHex: 'aa',
      outcome: 'not_submitted',
      cause: new DOMException('stop', 'AbortError'),
    });
    expect(aborted.retryable).toBe(false);
  });

  it('keeps one hierarchy with stable string codes', () => {
    const all: [WardensError, string][] = [
      [new ConfigError('x'), 'CONFIG'],
      [new NotInitializedError(), 'NOT_INITIALIZED'],
      [new TrustAnchorError('missing', 'x'), 'TRUST_ANCHOR'],
      [new InvalidInputError('integer', 'x'), 'INVALID_INPUT'],
      [new BallotRuleError('rule', 'x'), 'INVALID_INPUT'],
      [new ReceiptError('x'), 'INVALID_INPUT'],
      [new WaitTimeoutError('ready', 10), 'WAIT_TIMEOUT'],
      [new HubNetworkError('/v1/x', true), 'HUB_NETWORK'],
    ];
    for (const [err, code] of all) {
      expect(err).toBeInstanceOf(WardensError);
      expect(err).toBeInstanceOf(Error);
      expect(err.code).toBe(code);
      expect(err.name).toBe(err.constructor.name);
    }
    expect(new HubHttpError('/v1/x', 500, '')).toBeInstanceOf(HubError);
    expect(new TrustAnchorError('empty', 'x')).toBeInstanceOf(TrustListError);
    const api = new HubApiError({ route: '/v1/x', status: 404, hubCode: 'NotFound', detail: '' });
    expect(hasHubErrorCode(api, 'NotFound')).toBe(true);
    expect(hasHubErrorCode(api, 'Busy')).toBe(false);
    expect(hasHubErrorCode(new Error('NotFound'), 'NotFound')).toBe(false);
  });

  it('keeps hub text on the object only, cut at 512 characters', () => {
    const detail = `${'🗳'.repeat(600)}CANARY`;
    const api = new HubApiError({ route: '/v1/x', status: 400, hubCode: 'BadRequest', detail });
    expect(Array.from(api.detail)).toHaveLength(512);
    expect(api.message).not.toContain('🗳');
    const explorer = new ExplorerApiError({ apiCode: 4000, status: 400, detail });
    expect(Array.from(explorer.detail)).toHaveLength(512);
    expect(explorer.message).toBe('explorer API error 4000 (HTTP 400)');
  });
});
