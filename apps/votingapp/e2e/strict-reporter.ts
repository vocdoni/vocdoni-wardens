import type { Reporter, TestCase, TestResult } from '@playwright/test/reporter'

/** Under E2E_STRICT=1 a skipped test fails the run: on the test network every input exists. */
export default class StrictReporter implements Reporter {
  private skipped: string[] = []

  onTestEnd(test: TestCase, result: TestResult) {
    if (result.status === 'skipped') this.skipped.push(test.titlePath().filter(Boolean).join(' › '))
  }

  async onEnd() {
    if (this.skipped.length === 0) return undefined
    console.error(`E2E_STRICT=1: ${this.skipped.length} test(s) skipped:\n  ${this.skipped.join('\n  ')}`)
    return { status: 'failed' as const }
  }
}
