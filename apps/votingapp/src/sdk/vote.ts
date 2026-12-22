import {
  encodeAnswers,
  encodeReceiptCode,
  GateClient,
  hexToBytes,
  bytesToHex,
  solveChallenge,
  type CastStage,
  type MetadataDocument,
  WasmError,
} from '@vocdoni/wardens-sdk'
import type { Answer } from '~lib/answers'
import { newDemoKey, voterIdOf, withSigningSdk, type Anchor } from '~sdk/signers'
import type { OpenKey } from '~store/voter'

/** The steps a voter sees while a ballot is sent, in order. */
export type VotePhase = 'robot' | 'pass' | 'rules' | 'proving' | 'sending'

const PHASE_OF: Record<CastStage, VotePhase> = {
  'key-set': 'rules',
  policy: 'rules',
  weight: 'rules',
  building: 'proving',
  proving: 'proving',
  signing: 'proving',
  submitting: 'sending',
  retrying: 'sending',
  recasting: 'sending',
  certifying: 'sending',
}

export const PHASE_LABELS: Record<VotePhase, string> = {
  robot: 'Checking that you are not a robot',
  pass: 'Getting your voting pass',
  rules: 'Reading the rules of this vote',
  proving: 'Sealing your ballot and proving it follows the rules',
  sending: 'Sending the sealed ballot',
}

/**
 * The steps of one send, which ends once the hub queued the ballot; the wardens store it later
 * (`waitStored`). The robot check and the pass happen only when this browser holds no pass yet.
 */
export const phasesFor = (needsPass: boolean): VotePhase[] =>
  needsPass ? ['robot', 'pass', 'rules', 'proving', 'sending'] : ['rules', 'proving', 'sending']

/** After this long in the proving step the page says that a slow device takes longer. */
export const PROVING_SLOW_MS = 15_000

/**
 * Why a ballot could not be built on this device, when that is the cause: the proving worker
 * died or ran out of memory (`device`), or its code did not load (`load`). Both can be retried.
 */
export const sealFailure = (err: unknown): 'device' | 'load' | undefined => {
  for (let e: unknown = err, depth = 0; e instanceof Error && depth < 4; e = e.cause, depth++) {
    if (e instanceof WasmError) return e.reason === 'trap' || e.reason === 'worker' ? 'device' : 'load'
  }
  return undefined
}

export const SEAL_FAILURES = {
  device: {
    title: 'This device could not seal your ballot',
    text: 'Proving a ballot needs some free memory for a few seconds, and this device ran short or stopped the work. Close other tabs or apps and try again. Your choices are still here, and nothing was sent.',
  },
  load: {
    title: 'The code that seals your ballot did not load',
    text: 'Check your connection and try again. Your choices are still here, and nothing was sent.',
  },
} as const

/** The robot check often ends at once; its step stays this long so the voter sees it happen. */
export const ROBOT_STEP_MS = 800

/** Waits until `ms` have passed since `since`. */
export const atLeast = async (ms: number, since: number, now: () => number = Date.now): Promise<void> => {
  const left = ms - (now() - since)
  if (left > 0) await new Promise((resolve) => setTimeout(resolve, left))
}

interface CastArgs {
  hubUrl: string
  anchor: Anchor
  electionId: string
  paramsHex: string
  doc: MetadataDocument
  answer: Answer
  seed: string
  credential?: string
  onPhase?: (phase: VotePhase) => void
}

/** A sent ballot: its verification code and the digest its status is followed by. */
export interface Sent {
  code: string
  pkgDigest: string
}

/** Seals, proves and sends one ballot with the voter's key. The hub has queued it, not stored it yet. */
export const castAnswers = async (args: CastArgs): Promise<Sent> => {
  args.onPhase?.('rules')
  const votes = await encodeAnswers(args.doc, args.answer)
  return withSigningSdk(args.hubUrl, args.anchor, args.seed, async (sdk) => {
    const result = await sdk.castBallot(
      {
        electionId: args.electionId,
        votes,
        expectedParamsHex: args.paramsHex,
        ...(args.credential ? { credential: hexToBytes(args.credential) } : {}),
      },
      { onProgress: (p) => args.onPhase?.(PHASE_OF[p.stage] ?? 'sending') }
    )
    return { code: await encodeReceiptCode(result.receipt), pkgDigest: result.pkgDigest }
  })
}

/** Where a queued ballot ended: stored by the wardens (certified), or refused with the hub's reason. */
export type Stored = { state: 'stored' } | { state: 'refused'; reason: string }

/**
 * Follows a queued ballot until q wardens certified it, or the hub refused it (SPEC.md "Ingest
 * queue"). The SDK's wait goes on while the queue moves, so only a stalled queue times out.
 */
export const waitStored = async (args: {
  hubUrl: string
  anchor: Anchor
  electionId: string
  pkgDigest: string
  seed: string
  timeoutMs?: number
}): Promise<Stored> =>
  withSigningSdk(args.hubUrl, args.anchor, args.seed, async (sdk) => {
    const s = await sdk.waitForBallotStatus(args.electionId, args.pkgDigest, args.timeoutMs === undefined ? {} : { timeoutMs: args.timeoutMs })
    if (s.status === 'refused') return { state: 'refused', reason: s.refused?.reason ?? 'unknown' }
    if (s.status === 'rejected') return { state: 'refused', reason: 'rejected' }
    return { state: 'stored' }
  })

/** How long after a wait for the wardens ended without an answer the voter's page asks again. */
export const RESUME_WAIT_MS = 5_000

/** A refusal in plain words, for the voter. */
export const refusalText = (reason: string): string =>
  ({
    ElectionClosed: 'the vote closed before the wardens could store it',
    CustodyRefused: 'the wardens could not accept it',
    QuarantineFull: 'the service had no room to hold it for a check',
    CastAtBehind: 'a newer vote of yours was already stored',
    VoterQueueFull: 'too many of your votes were waiting at once',
    VoterRateLimited: 'you voted many times in a short while; try again in a minute',
    rejected: 'a warden showed that it was not valid',
  })[reason] ?? 'the service refused it'

/**
 * The key and pass of an open election's voter: this browser's own key, made on the first vote,
 * and the gate's credential for it. A known key gets its credential again, so a revote works.
 */
export const openVoterKey = async (args: {
  gateUrl: string
  electionId: string
  stored: OpenKey | undefined
  onPhase?: (phase: VotePhase) => void
  signal?: AbortSignal
}): Promise<OpenKey> => {
  if (args.stored?.credential) return args.stored
  let key = args.stored
  if (!key) {
    const made = await newDemoKey()
    key = { ...made, voterId: await voterIdOf(made.publicKey) }
  }
  const gate = new GateClient({ url: args.gateUrl })
  args.onPhase?.('robot')
  const shown = Date.now()
  const solution = await solveChallenge(await gate.challenge(args.signal), args.signal)
  await atLeast(ROBOT_STEP_MS, shown)
  args.onPhase?.('pass')
  const credential = await gate.requestCredential({ electionId: args.electionId, voterId: key.voterId, solution }, args.signal)
  return { ...key, credential: bytesToHex(credential) }
}
