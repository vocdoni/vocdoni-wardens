/**
 * A scripted stand-in for the wasm verifier (`VITE_VERIFY_MOCK=1`): same exports, answers from
 * the fixtures. It verifies nothing; it exists so the UI can be built and tested without Rust.
 */
import { createMockVerifierModule, sha256Hex, type MockVerifierCall } from '@vocdoni/wardens-sdk'
import {
  ballotAt,
  batchCount,
  findBallot,
  mockHex,
  mockHub,
  paramsHexOf,
  type MockElection,
  type MockHub,
} from '~mocks/fixtures'

const listedKeys = (text: string) =>
  new Set(
    text
      .split('\n')
      .map((line) => line.trim().split(/\s+/)[0]?.toLowerCase())
      .filter((key) => /^[0-9a-f]{64}$/.test(key ?? ''))
  )

/** A full check's receipt part, in the crate's shape. */
const receiptOf = (e: MockElection, pkgDigest: string, pinned: boolean) => {
  const coord = findBallot(e, pkgDigest)
  const fate = { pkgDigest, pinned, voterId: null, countedIndex: null, countedTotal: null }
  if (!coord) {
    const unknown = { batchNo: null, position: null, finalForVoter: null, excluded: null }
    return { ...fate, ...unknown, logged: false, counted: false }
  }
  const b = ballotAt(e, coord)
  return {
    ...fate,
    logged: true,
    batchNo: coord[0],
    position: coord[1],
    finalForVoter: !b.superseded,
    excluded: b.excluded,
    counted: b.counted,
  }
}

/** The light check knows only whether the certified counted set holds the receipt. */
const lightReceiptOf = (e: MockElection, pkgDigest: string) => {
  const coord = findBallot(e, pkgDigest)
  const counted = coord ? ballotAt(e, coord).counted : false
  return {
    pkgDigest,
    logged: null,
    batchNo: null,
    position: null,
    voterId: null,
    finalForVoter: null,
    excluded: null,
    counted,
    pinned: true,
    countedIndex: counted ? 0 : null,
    countedTotal: counted ? 1 : null,
  }
}

const consistencyOf = (c: MockElection['consistency']) =>
  c === 'no_cross_check' ? 'noCrossCheck' : c

const respond = (call: MockVerifierCall) => {
  const light = call.kind === 'checkReceipt'
  const hub: MockHub | undefined = mockHub(call.hubUrl)
  const e = hub?.elections.find((x) => x.electionId === call.electionId)
  const proofs = Boolean(e?.verified && call.checkBallotProofs)
  const base = {
    hubUrl: call.hubUrl,
    electionId: call.electionId,
    paramsDigest: null as string | null,
    verifiedElection: null as boolean | null,
    manifestHead: null as string | null,
    state: null as string | null,
    tally: null as string[] | null,
    consistency: null as string | null,
    excludedCount: null as number | null,
    partials: null as number | null,
    checkKind: light ? 'light' : proofs ? 'fullWithProofs' : 'full',
    ballotProofsChecked: false,
    receipt: null as ReturnType<typeof receiptOf> | ReturnType<typeof lightReceiptOf> | null,
    trustSource: call.trustSource,
    trustListSha256: call.trustSource === 'hub' ? null : sha256Hex(call.trustedListText),
    bytesReceived: 0,
    error: null as string | null,
  }
  const answer = (verdict: string, over: Partial<typeof base> = {}, batches = 0) => ({
    report: { verdict, ...base, ...over },
    batches,
  })

  if (!hub || !e) return answer('incomplete', { error: 'the hub does not know this election' })
  base.paramsDigest = mockHex(`${e.key}/params-digest`)

  if (call.trustSource !== 'hub') {
    const keys = listedKeys(call.trustedListText)
    const missing = hub.wardens.find((w) => !keys.has(w.slhPk))
    if (missing) {
      return answer('refuted', {
        error: `key set: committee warden ${missing.wardenId.slice(0, 12)} is not in the trusted list`,
      })
    }
  }

  base.verifiedElection = e.verified
  if (light) {
    if (!e.verified) return answer('incomplete', { error: 'the light check needs a verified election' })
    if (call.expectedParamsHex !== paramsHexOf(e)) {
      return answer('refuted', { error: "the receipt's params are not the params this election was created with" })
    }
    if (e.state !== 'finished') return answer('notClosed')
    return answer('verified', {
      state: 'finished',
      tally: e.tally,
      consistency: consistencyOf(e.consistency),
      receipt: lightReceiptOf(e, call.pkgDigest ?? ''),
      bytesReceived: 48_112,
    })
  }

  // A receipt file pins its params before anything else is read.
  if (call.expectedParamsHex !== undefined && call.expectedParamsHex !== paramsHexOf(e)) {
    return answer('refuted', { error: 'the served params differ from the pinned ones' })
  }
  const steps = Math.min(batchCount(e), 12)
  const bytes = steps * 26_400
  if (e.verifierOutcome === 'trap') throw new Error('RuntimeError: unreachable executed')
  if (e.verifierOutcome === 'incomplete') {
    return answer('incomplete', { bytesReceived: 26_400, error: 'log: the connection closed after batch 1 of 2' }, 1)
  }
  if (e.verifierOutcome === 'refuted') {
    return answer(
      'refuted',
      { bytesReceived: bytes, error: 'aggregate check: the partial sum of warden 2 does not open its commitment sum' },
      steps
    )
  }
  if (e.state === 'failed' && e.failure === 'inconsistent') {
    return answer(
      'verified',
      {
        state: 'failed_inconsistent',
        manifestHead: mockHex(`${e.key}/manifest`),
        partials: e.partials.length,
        excludedCount: e.excluded.length,
        bytesReceived: bytes,
      },
      steps
    )
  }
  if (e.state !== 'finished') return answer('notClosed', { bytesReceived: 2_048 }, Math.min(steps, 1))

  return answer(
    'verified',
    {
      state: 'finished',
      manifestHead: mockHex(`${e.key}/manifest`),
      tally: e.tally,
      consistency: consistencyOf(e.consistency),
      excludedCount: e.excluded.length,
      partials: e.partials.length,
      ballotProofsChecked: proofs,
      receipt: call.pkgDigest ? receiptOf(e, call.pkgDigest, call.expectedParamsHex !== undefined) : null,
      bytesReceived: bytes,
    },
    steps
  )
}

const mock = createMockVerifierModule(respond, { stepMs: 120 })

export const verify_election = mock.verify_election
export const check_receipt = mock.check_receipt
