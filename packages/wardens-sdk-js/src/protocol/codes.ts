// The variant names of `wire::ErrorCode` and `wire::AdmissionError`, in declaration order;
// test/protocol/unit fails when the Rust enums gain or lose a variant.

export const HUB_ERROR_CODES = [
  'BadRequest',
  'BodyTooLarge',
  'BatchTooLarge',
  'EmptyBatch',
  'NotFound',
  'InvalidParams',
  'BadSignature',
  'ElectionExists',
  'CensusMismatch',
  'CommitteeNotConnected',
  'InvalidState',
  'NotOpen',
  'BatchRejected',
  'Busy',
  'InsufficientCustody',
  'Conflict',
  'ConflictingTallyInput',
  'Unauthorized',
  'Internal',
  'Unavailable',
  'ProtocolVersion',
] as const;

/** The code of a hub `ApiError` on the `/v1` routes. */
export type HubErrorCode = (typeof HUB_ERROR_CODES)[number];

export const ADMISSION_ERROR_CODES = [
  'Malformed',
  'WrongElection',
  'VoterIdMismatch',
  'NotInCensus',
  'BadVoterSignature',
  'InvalidProof',
  'DuplicatePackage',
  'ReusedNonce',
  'Quarantined',
  'QuarantineFull',
  'TooManyRejected',
  'NoCredential',
  'BadCredential',
  'VoterCapReached',
  'WeightMismatch',
  'CastAtOutOfWindow',
  'CastAtBehind',
] as const;

/** Why the hub refused one package of a batch. */
export type AdmissionErrorCode = (typeof ADMISSION_ERROR_CODES)[number];

/** `ErrorCode::is_retryable`: the same request may succeed later. */
export const RETRYABLE_HUB_ERROR_CODES: ReadonlySet<HubErrorCode> = new Set<HubErrorCode>([
  'Busy',
  'InsufficientCustody',
  'Unavailable',
]);

export const isHubErrorCode = (value: unknown): value is HubErrorCode =>
  typeof value === 'string' && (HUB_ERROR_CODES as readonly string[]).includes(value);

export const isAdmissionErrorCode = (value: unknown): value is AdmissionErrorCode =>
  typeof value === 'string' && (ADMISSION_ERROR_CODES as readonly string[]).includes(value);
