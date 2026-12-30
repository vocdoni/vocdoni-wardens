// A voting page driven by the Playwright test: it exposes steps on window.wardens and a 50 ms
// UI timer, so the test can tell that the main thread stays free while WASM works.
import { LocalSigner, WardensSDK } from '@vocdoni/wardens-sdk'

const cfg = await (await fetch('/config.json')).json()

const ticks = []
setInterval(() => ticks.push(performance.now()), 50)

/** The longest stretch without a tick inside [from, to], and the ticks that fell in it. */
const gaps = (from, to) => {
  const inside = ticks.filter(t => t >= from && t <= to)
  const points = [from, ...inside, to]
  let maxGap = 0
  for (let i = 1; i < points.length; i++) maxGap = Math.max(maxGap, points[i] - points[i - 1])
  return { maxGap, ticks: inside.length, ms: to - from }
}

const timed = async run => {
  const from = performance.now()
  const value = await run()
  return { value, ...gaps(from, performance.now()) }
}

let sdk
let signer
const ballot = { electionId: cfg.electionId, votes: [1, 0], weight: 1 }

window.wardens = {
  async init() {
    signer = await LocalSigner.generate()
    sdk = new WardensSDK({
      hubUrl: cfg.hub,
      trustedWardens: cfg.trusted,
      signer,
      clock: () => cfg.now,
      retry: { attempts: 4, backoffMs: 50 },
    })
    await sdk.init()
    return {
      selfTest: await sdk.runtime().call('self_test', []),
      secure: window.isSecureContext,
      subtle: typeof crypto.subtle,
    }
  },

  // The proof is the long step; the hub answers 503 once, then quarantines the ballot.
  cast: () => {
    const stages = []
    const t0 = performance.now()
    return timed(async () => {
      const result = await sdk.castBallot(ballot, {
        onProgress: e => stages.push({ ...e, at: performance.now() - t0 }),
      })
      const at = name => stages.find(s => s.stage === name)?.at
      const proof = gaps(t0 + at('proving'), t0 + at('signing'))
      return { status: result.status, attempts: result.attempts, stages, proof }
    })
  },

  // Aborts a cast once it is proving: it must reject at once and leave the SDK usable.
  async castAndAbort() {
    const controller = new AbortController()
    const from = performance.now()
    let abortedAt = 0
    const outcome = await sdk
      .castBallot(ballot, {
        signal: controller.signal,
        onProgress: e => {
          if (e.stage === 'proving' && !abortedAt) {
            abortedAt = performance.now()
            setTimeout(() => controller.abort(), 300)
          }
        },
      })
      .then(
        () => 'completed',
        err => `${err?.name}`
      )
    const settledAt = performance.now()
    const voterId = await sdk.voter.getVoterId()
    return { outcome, abortedAt: abortedAt - from, rejectedAfterMs: settledAt - abortedAt, usable: voterId.length === 64, ...gaps(from, settledAt) }
  },

  // Six proofs one after the other: a work operation long enough to stall a blocked main thread.
  longWork: () =>
    timed(async () => {
      for (let i = 0; i < 6; i++) await sdk.voter.buildBallot(ballot)
      return { built: 6 }
    }),

  // The whole-election check in a verify worker.
  verify: () =>
    timed(async () => {
      const report = await sdk.verifyElection(cfg.electionId, { receipt: cfg.counted })
      return { verdict: report.verdict, state: report.state, error: report.error }
    }),

  async verifyAndCancel() {
    const controller = new AbortController()
    const from = performance.now()
    const report = await sdk.verifyElection(cfg.electionId, {
      receipt: cfg.counted,
      signal: controller.signal,
      onProgress: () => controller.abort(),
    })
    return { verdict: report.verdict, ...gaps(from, performance.now()) }
  },

  async destroy() {
    await sdk.destroy()
    await signer.destroy()
  },
}
window.__ready = true
