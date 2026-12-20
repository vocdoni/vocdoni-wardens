import { ElectionSubmissionError, HubApiError, HubNetworkError, TrustAnchorError, WasmError } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { actionErrorText } from './actionErrors'

const refused = (hubCode: string) =>
  new HubApiError({ route: '/v1/elections', status: 403, hubCode: hubCode as never, detail: '<script>hub text</script>' })

describe('actionErrorText', () => {
  it('names the common failures', () => {
    expect(actionErrorText(new TrustAnchorError('missing', 'no list'))).toMatch(/list of trusted wardens/)
    expect(actionErrorText(new HubNetworkError('/v1/elections', false))).toMatch(/cors-write-origin/)
    expect(actionErrorText(refused('Unauthorized'))).toMatch(/organizer allowlist/)
  })

  it('says what a device that could not do the work can try', () => {
    expect(actionErrorText(new WasmError('trap', 'unreachable'))).toMatch(/lack of free memory\. Close other tabs or apps and try again/)
    expect(actionErrorText(new WasmError('load', 'HTTP 503'))).toMatch(/did not load\. Check your connection/)
  })

  it('never shows the hub’s own text', () => {
    expect(actionErrorText(refused('Unauthorized'))).not.toMatch(/hub text/)
    expect(actionErrorText(refused('SomethingElse'))).not.toMatch(/hub text/)
  })

  it('says where the keys are when an election’s creation is uncertain', () => {
    const fields = { electionId: 'ab'.repeat(32), paramsHex: '00', cause: new HubNetworkError('/v1/elections', true) }
    expect(actionErrorText(new ElectionSubmissionError({ ...fields, outcome: 'unknown' }))).toMatch(/keys are kept/)
    expect(actionErrorText(new ElectionSubmissionError({ ...fields, outcome: 'not_submitted' }))).toMatch(/voting service did not answer/)
  })
})
