import { TrustAnchorError } from '../errors';

/**
 * How an entry point uses the trusted list (the SDK spec §3 trust table); {@link trustFor}
 * applies it. `optionalVerify` is `verify` when the call sets `verify`, else `none`.
 */
export type TrustRule = 'anchor' | 'certify' | 'verify' | 'optionalVerify' | 'none';

export const TRUST_RULES = Object.freeze({
  prepareElection: 'anchor',
  submitElection: 'anchor',
  createElection: 'anchor',
  waitForReady: 'anchor',
  buildBallot: 'anchor',
  submitBallot: 'anchor',
  castBallot: 'anchor',
  checkReceipt: 'anchor',
  getBallotStatus: 'certify',
  watchBallotStatus: 'certify',
  waitForBallotStatus: 'certify',
  verifyElection: 'verify',
  waitForResult: 'optionalVerify',
  closeElection: 'none',
  extendTallyDeadline: 'none',
  watchElection: 'none',
  csp: 'none',
  api: 'none',
  localSigner: 'none',
  checkSignRequest: 'none',
  parseReceipt: 'none',
} as const satisfies Record<string, TrustRule>);

export type TrustedCall = keyof typeof TRUST_RULES;

export interface TrustCallOptions {
  /** Status calls: check the custody certificate. Default true. */
  certify?: boolean;
  /** `waitForResult`: verify the tally. */
  verify?: boolean;
  /** Check against the hub's own `/v1/wardens`; only where no list is configured. */
  selfConsistency?: boolean;
}

/**
 * What a call may anchor on: `list` (the configured list), `hub` (a self-consistency check) or
 * `none` (it trusts no warden). Throws {@link TrustAnchorError} before any hub data is trusted.
 */
export const trustFor = (
  call: TrustedCall,
  hasList: boolean,
  options: TrustCallOptions = {}
): 'list' | 'hub' | 'none' => {
  const rule: TrustRule = TRUST_RULES[call];
  const verifies = rule === 'verify' || (rule === 'optionalVerify' && options.verify === true);
  if (options.selfConsistency) {
    if (!verifies) {
      throw new TrustAnchorError('hub_not_allowed', `${call} cannot anchor on the hub's own list`);
    }
    if (hasList) {
      throw new TrustAnchorError(
        'hub_not_allowed',
        'selfConsistency is refused while a trusted list is configured'
      );
    }
    return 'hub';
  }
  const needsList =
    rule === 'anchor' || verifies || (rule === 'certify' && options.certify !== false);
  if (!needsList) return 'none';
  if (!hasList) {
    throw new TrustAnchorError('missing', `${call} needs a trusted-wardens list`);
  }
  return 'list';
};
