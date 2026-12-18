/**
 * A scripted stand-in for the SDK's runtime worker (`VITE_VERIFY_MOCK=1`, see ~mocks/install): it
 * speaks the runtime's message protocol and answers from the fixtures. It verifies nothing.
 */
import { TrustAnchorError, parseTrustedWardens } from '@vocdoni/wardens-sdk'
import { sha256Hex } from '~mocks/sha256'
import {
  ballotAt,
  batchCount,
  findBallot,
  mockCodeParts,
  mockHex,
  mockHub,
  mockMetadataElection,
  mockParamsDigest,
  mockPolicyElection,
  MOCK_HUBS,
  otherParamsHexOf,
  paramsHexOf,
  type MockElection,
  type MockHub,
} from '~mocks/fixtures'

interface MockVerifierCall {
  kind: 'verifyElection' | 'checkReceipt'
  hubUrl: string
  electionId: string
  trustedListText: string
  trustSource: string
  checkBallotProofs: boolean
  pkgDigest?: string
  expectedParamsHex?: string
}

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

const consistencyOf = (c: MockElection['consistency']) => (c === 'no_cross_check' ? 'noCrossCheck' : c)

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
    errorCode: null as string | null,
  }
  const answer = (verdict: string, over: Partial<typeof base> = {}, batches = 0) => ({
    report: { verdict, ...base, ...over },
    batches,
  })

  // Receipts are unsigned: other params are the receipt's problem, never a refutation (ruling R36).
  const receiptMismatch = () =>
    answer('incomplete', {
      paramsDigest: null,
      error: "the receipt's params are not the params the trusted wardens and the organizer signed for this election",
      errorCode: 'receipt_params_mismatch',
    })

  if (!hub || !e) return answer('incomplete', { error: 'the hub does not know this election' })
  base.paramsDigest = mockParamsDigest(e)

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
    if (call.expectedParamsHex !== paramsHexOf(e)) return receiptMismatch()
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
  if (call.expectedParamsHex !== undefined && call.expectedParamsHex !== paramsHexOf(e)) return receiptMismatch()
  const steps = Math.min(batchCount(e), 12)
  const bytes = steps * 26_400
  if (e.verifierOutcome === 'trap') throw new Trap()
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

class Trap extends Error {}

class ReceiptRefused extends Error {}

class PolicyRefused extends Error {
  constructor(
    readonly kind: 'verification' | 'invalidInput',
    readonly reason: string
  ) {
    super(reason)
  }
}

// `policy_view`: the fixture's policy for the mock bytes, and its field tally for exactly its lanes.
const policyView = (bytes: Uint8Array, lanes: BigUint64Array | null) => {
  const e = mockPolicyElection(bytes)
  if (!e?.policy) throw new PolicyRefused('verification', 'policy')
  const same = lanes !== null && e.tally !== null && e.tally.join() === Array.from(lanes, String).join()
  if (lanes !== null && !same) throw new PolicyRefused('invalidInput', 'tally')
  return JSON.stringify({
    electionId: e.electionId,
    sha256: mockHex(`${e.key}/policy-sha256`),
    policyDigest: mockHex(`${e.key}/policy`),
    rulesDigest: mockHex(`${e.key}/rules`),
    paramsDigest: mockParamsDigest(e),
    ...e.policy,
    fieldTally: lanes === null ? null : e.fieldTally,
  })
}

class Refused extends Error {
  constructor(
    readonly kind: 'verification' | 'invalidInput',
    readonly reason: string
  ) {
    super(reason)
  }
}
type Doc = NonNullable<MockElection['metadata']>['doc']
const layoutOf = (doc: Doc) => {
  let first = 0
  const questions = doc.questions.map((q) => {
    const fields = q.options.length + (q.blank ? 1 : 0)
    const multiple = q.type === 'multiple'
    const at = { kind: q.type, first, fields, blank: Boolean(q.blank) }
    first += fields
    return { ...at, min: multiple ? (q.min ?? 1) : q.type === 'ranked' ? fields : 1, max: multiple ? (q.max ?? fields) : q.type === 'ranked' ? fields : 1 }
  })
  const maxValue = Math.max(...doc.questions.map((q) => (q.type === 'ranked' ? q.options.length - 1 : 1)))
  return { numFields: first, maxValue, questions }
}
// `metadata_open`: the fixture's document for the election it is stored for, unless it is the forged one.
const metadataOpen = (bytes: Uint8Array, electionId: string) => {
  const e = mockMetadataElection(electionId)
  const text = new TextDecoder().decode(bytes)
  if (!e?.metadata || e.metadata.tampered || text !== JSON.stringify(e.metadata.doc)) {
    throw new Refused('verification', 'metadata_mismatch')
  }
  return JSON.stringify({ metadata: e.metadata.doc, layout: layoutOf(e.metadata.doc) })
}
// `tally_decode`: the sum checks of SPEC.md "Election metadata", on exact integers.
const tallyDecode = (bytes: Uint8Array, tally: BigUint64Array, counted: bigint) => {
  const doc = JSON.parse(new TextDecoder().decode(bytes)) as Doc
  return JSON.stringify(
    layoutOf(doc).questions.map((q) => {
      const values = Array.from(tally.slice(q.first, q.first + q.fields))
      const sum = values.reduce((a, b) => a + b, 0n)
      const n = BigInt(q.fields)
      const cap = q.kind === 'ranked' ? counted * (n - 1n) : counted
      const sums =
        q.kind === 'single'
          ? sum === counted
          : q.kind === 'ranked'
            ? sum === (counted * n * (n - 1n)) / 2n
            : sum >= counted * BigInt(q.min) && sum <= counted * BigInt(q.max)
      const consistent = sums && values.every((v) => v <= cap)
      const whole = q.kind === 'single' ? sum : counted
      const share = (v: bigint) => (!consistent || q.kind === 'ranked' || whole === 0n ? null : Number(v) / Number(whole))
      return { kind: q.kind, blank: q.blank, consistent, options: values.map((v) => ({ value: v.toString(), share: share(v) })) }
    })
  )
}
const codeDecode = (code: string) => {
  const parts = mockCodeParts(code.trim())
  if (!parts) throw new Refused('invalidInput', 'receipt_code')
  return parts
}
// `receipt_code_resolve`: the code's params digest must be the election's, as served.
const codeResolve = (code: string) => {
  const parts = codeDecode(code)
  const e = MOCK_HUBS.flatMap((h) => h.elections).find((x) => x.electionId === parts.electionId)
  if (!e || parts.paramsDigest !== mockParamsDigest(e)) throw new Refused('verification', 'receipt_params_mismatch')
  return JSON.stringify({ electionId: parts.electionId, pkgDigest: parts.pkgDigest, paramsHex: paramsHexOf(e) })
}
// `receipt_check`: the params must "decode" (be one of the mock's) and name the election.
const receiptCheck = (json: string) => {
  const { electionId, paramsHex } = JSON.parse(json) as { electionId: string; paramsHex: string }
  const e = MOCK_HUBS.flatMap((h) => h.elections).find((x) => x.electionId === electionId)
  if (e && paramsHex !== paramsHexOf(e) && paramsHex !== otherParamsHexOf(e)) {
    throw new ReceiptRefused('params: they do not decode')
  }
  return json
}

// The runtime's protocol (the SDK's src/runtime/protocol.ts): an `init`, then calls by id.
type ToInstance = { type: 'init' } | { type: 'call'; id: number; op: string; args: unknown[] }

const STEP_MS = 120
const wait = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))
const post = (message: unknown) => self.postMessage(message)
const some = (value: unknown) => (typeof value === 'string' ? value : undefined)

const run = async (id: number, op: string, args: unknown[]): Promise<unknown> => {
  if (op === 'receipt_check') return receiptCheck(args[0] as string)
  if (op === 'policy_view') return policyView(args[0] as Uint8Array, args[1] as BigUint64Array | null)
  if (op === 'metadata_open') return metadataOpen(args[0] as Uint8Array, args[2] as string)
  if (op === 'tally_decode') return tallyDecode(args[0] as Uint8Array, args[2] as BigUint64Array, args[3] as bigint)
  if (op === 'receipt_code_decode') return JSON.stringify(codeDecode(args[0] as string))
  if (op === 'receipt_code_resolve') return codeResolve(args[0] as string)
  if (op === 'trusted_describe') {
    const text = args[0] as string
    return JSON.stringify({ count: parseTrustedWardens(text).length, sha256: sha256Hex(text) })
  }
  if (op === 'verify_election') {
    const [hubUrl, electionId, trustedListText, trustSource, checkBallotProofs, receipt, params] = args
    const call = { hubUrl, electionId, trustedListText, trustSource, checkBallotProofs } as MockVerifierCall
    const { report, batches } = respond({
      ...call,
      kind: 'verifyElection',
      pkgDigest: some(receipt),
      expectedParamsHex: some(params),
    })
    for (let done = 1; done <= batches; done++) {
      await wait(STEP_MS)
      post({
        type: 'progress',
        id,
        value: { phase: 'batches', batchesDone: done, batchesTotal: batches, proofsChecked: 0 },
      })
    }
    return report
  }
  if (op === 'check_receipt') {
    const [hubUrl, electionId, pkgDigest, trustedListText, trustSource, expectedParamsHex] = args as string[]
    const call = { hubUrl, electionId, pkgDigest, trustedListText, trustSource, expectedParamsHex }
    const { report } = respond({ ...call, kind: 'checkReceipt', checkBallotProofs: false })
    await wait(STEP_MS)
    return report
  }
  throw new Error(`the mock verifier does not serve ${op}`)
}

self.onmessage = ({ data }: MessageEvent<ToInstance>) => {
  if (data.type === 'init') return post({ type: 'ready' })
  run(data.id, data.op, data.args).then(
    (value) => post({ type: 'result', id: data.id, value }),
    (err: unknown) => {
      const message = err instanceof Error ? err.message : String(err)
      const error =
        err instanceof Trap
          ? { type: 'trap', message: 'unreachable executed' }
          : err instanceof TrustAnchorError
            ? { type: 'wasm', value: { kind: 'trustAnchor', reason: err.reason, detail: message } }
            : err instanceof ReceiptRefused
              ? { type: 'wasm', value: { kind: 'invalidInput', reason: 'receipt', detail: message } }
              : err instanceof PolicyRefused || err instanceof Refused
                ? { type: 'wasm', value: { kind: err.kind, reason: err.reason, detail: message } }
              : { type: 'fault', message }
      post({ type: 'error', id: data.id, error })
    }
  )
}
