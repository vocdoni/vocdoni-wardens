import {
  encodeAnswers,
  encodeReceiptCode,
  GateClient,
  hexToBytes,
  bytesToHex,
  solveChallenge,
  type CastStage,
  type MetadataDocument,
} from '@vocdoni/wardens-sdk'
import type { Answer } from '~lib/answers'
import { newDemoKey, voterIdOf, withSigningSdk, type Anchor } from '~sdk/signers'
import type { OpenKey } from '~store/voter'

/** The steps a voter sees while a ballot is sent, in order. */
export type VotePhase = 'robot' | 'pass' | 'sealing' | 'sending' | 'confirming'

const PHASE_OF: Record<CastStage, VotePhase> = {
  'key-set': 'sealing',
  policy: 'sealing',
  weight: 'sealing',
  building: 'sealing',
  proving: 'sealing',
  signing: 'sealing',
  submitting: 'sending',
  retrying: 'sending',
  recasting: 'sending',
  certifying: 'confirming',
}

export const PHASE_LABELS: Record<VotePhase, string> = {
  robot: 'Checking you are not a robot',
  pass: 'Getting your voting pass',
  sealing: 'Sealing your ballot on this device',
  sending: 'Sending the sealed ballot',
  confirming: 'Waiting for the wardens to confirm they stored it',
}

export const phasesFor = (open: boolean): VotePhase[] =>
  open ? ['robot', 'pass', 'sealing', 'sending', 'confirming'] : ['sealing', 'sending', 'confirming']

interface CastArgs {
  hubUrl: string
  anchor: Anchor
  electionId: string
  paramsHex: string
  doc: MetadataDocument
  answers: readonly Answer[]
  seed: string
  credential?: string
  onPhase?: (phase: VotePhase) => void
}

/** Seals and sends one ballot with the voter's key; the verification code of what was logged. */
export const castAnswers = async (args: CastArgs): Promise<string> => {
  args.onPhase?.('sealing')
  const votes = await encodeAnswers(args.doc, args.answers)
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
    return encodeReceiptCode(result.receipt)
  })
}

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
  const solution = await solveChallenge(await gate.challenge(args.signal), args.signal)
  args.onPhase?.('pass')
  const credential = await gate.requestCredential({ electionId: args.electionId, voterId: key.voterId, solution }, args.signal)
  return { ...key, credential: bytesToHex(credential) }
}
