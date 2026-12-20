import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { WasmError, type ElectionDetail, type MetadataDocument } from '@vocdoni/wardens-sdk'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { loadLastVote, saveLastVote } from '~store/voter'
import { renderUi } from '~test/render'
import { RESUME_WAIT_MS } from '~sdk/vote'
import { Ballot } from './Ballot'

const HUB = 'http://localhost:8700'
const ID = 'ab'.repeat(32)

const { waitStored, castAnswers } = vi.hoisted(() => ({ waitStored: vi.fn(), castAnswers: vi.fn() }))
vi.mock('~sdk/vote', async (original) => ({ ...(await original<typeof import('~sdk/vote')>()), waitStored, castAnswers }))

vi.mock('@vocdoni/wardens-ui', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-ui')>()),
  useHub: () => ({ hubUrl: HUB }),
}))

const doc = {
  metadata: {
    title: 'T',
    description: '',
    access: 'links',
    layout: { type: 'single', options: [{ title: 'Ave Verum', description: '' }, { title: 'Locus Iste', description: '' }] },
  },
  layout: { kind: 'single', choices: 2, blank: false, min: 1, max: 1, numFields: 2, groupSize: null },
} as unknown as MetadataDocument
const election = { electionId: ID, end: 1_900_000_000, paramsHex: '00' } as unknown as ElectionDetail

const show = () =>
  renderUi(
    <QueryClientProvider client={new QueryClient()}>
      <Ballot election={election} doc={doc} anchor={{ text: '', source: 'config' }} voter={{ mode: 'link', seed: 'aa'.repeat(32), voterId: 'v1' }} />
    </QueryClientProvider>
  )

describe('Ballot, changing a vote', () => {
  beforeEach(() => window.localStorage.clear())

  it('shows the vote this device remembers and fills it in again', () => {
    saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, answer: [1], replaced: true })
    show()
    expect(screen.getByTestId('sent-summary').textContent).toMatch(/Your vote now.*Locus Iste.*on this device only/)
    expect(screen.getByTestId('replaced-note')).toBeTruthy()
    expect(screen.getByTestId('keep-link-note').textContent).toMatch(/Keep the e-mail or message/)
    fireEvent.click(screen.getByTestId('change-vote'))
    expect(screen.getByTestId('change-note').textContent).toBe('Your last vote is filled in; change what you want and vote again.')
    expect((screen.getByRole('radio', { name: /Locus Iste/ }) as HTMLInputElement).checked).toBe(true)
    expect((screen.getByTestId('vote-button') as HTMLButtonElement).disabled).toBe(false)
  })

  it('forgets the choices on this device and keeps the verification code', () => {
    saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, answer: [1] })
    const first = show()
    expect(screen.getByTestId('sent-summary').textContent).toMatch(/Forget my choices on this device/)
    fireEvent.click(screen.getByTestId('forget-choices'))
    expect(screen.queryByTestId('sent-summary')).toBeNull()
    expect(screen.getByTestId('choices-forgotten').textContent).toMatch(/removed from this device/)
    expect(screen.getByTestId('verification-code').textContent).toContain('CODE')
    expect(loadLastVote(window.localStorage, HUB, ID, 'v1')).toEqual({ code: 'CODE', at: 1 })
    expect(window.localStorage.getItem('wardens-votingapp.voter.v1')).not.toContain('answer')
    // The next visit shows no choices, and a change of vote starts empty.
    first.unmount()
    show()
    expect(screen.queryByTestId('sent-summary')).toBeNull()
    fireEvent.click(screen.getByTestId('change-vote'))
    expect(screen.getByTestId('change-note').textContent).toBe('Fill in the ballot again.')
  })

  it('starts empty when the device remembers no choices, or ones that no longer fit', () => {
    saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, answer: [7] })
    show()
    expect(screen.queryByTestId('sent-summary')).toBeNull()
    fireEvent.click(screen.getByTestId('change-vote'))
    expect(screen.getByTestId('change-note').textContent).toBe('Fill in the ballot again.')
    expect((screen.getByRole('radio', { name: /Locus Iste/ }) as HTMLInputElement).checked).toBe(false)
  })
})

describe('Ballot, proving on this device', () => {
  beforeEach(() => {
    window.localStorage.clear()
    waitStored.mockReset().mockResolvedValue({ state: 'stored' })
    castAnswers.mockReset()
  })

  const pick = () => fireEvent.click(screen.getByRole('radio', { name: /Locus Iste/ }))

  it('lists the steps with the proof as one of them, and says how long it takes', async () => {
    let finish: (sent: { code: string; pkgDigest: string }) => void = () => undefined
    castAnswers.mockImplementation((args: { onPhase: (phase: string) => void }) => {
      args.onPhase('proving')
      return new Promise((resolve) => (finish = resolve))
    })
    show()
    pick()
    fireEvent.click(screen.getByTestId('vote-button'))
    const sending = await screen.findByTestId('sending')
    expect(sending.textContent).toMatch(/takes a few seconds and longer on an older phone/)
    const now = sending.querySelector('li[aria-current=step]')
    expect(now?.getAttribute('data-phase')).toBe('proving')
    expect(now?.textContent).toMatch(/Sealing your ballot and proving it follows the rules/)
    expect(screen.getByTestId('proving-note').textContent).toMatch(/Your device does this work itself/)
    finish({ code: 'CODE', pkgDigest: 'dd'.repeat(32) })
    expect((await screen.findByTestId('sent-choices')).textContent).toBe('Locus Iste')
  })

  it('keeps the choices when the device cannot prove, and sends them on a retry', async () => {
    castAnswers.mockRejectedValueOnce(new WasmError('trap', 'unreachable')).mockResolvedValueOnce({ code: 'CODE', pkgDigest: 'dd'.repeat(32) })
    show()
    pick()
    fireEvent.click(screen.getByTestId('vote-button'))
    expect((await screen.findByTestId('vote-error')).textContent).toMatch(/Close other tabs or apps and try again\. Your choices are still here, and nothing was sent/)
    expect(screen.getByText('This device could not seal your ballot')).toBeTruthy()
    expect((screen.getByRole('radio', { name: /Locus Iste/ }) as HTMLInputElement).checked).toBe(true)
    fireEvent.click(screen.getByTestId('retry-vote'))
    await waitFor(() => expect(screen.getByTestId('voted')).toBeTruthy())
    expect(castAnswers).toHaveBeenCalledTimes(2)
    expect(castAnswers.mock.calls[1][0]).toMatchObject({ answer: [1] })
  })

  it('offers no retry button for a refusal that a retry would not change', async () => {
    castAnswers.mockRejectedValueOnce(new Error('refused'))
    show()
    pick()
    fireEvent.click(screen.getByTestId('vote-button'))
    expect((await screen.findByTestId('vote-error')).textContent).toBe('refused')
    expect(screen.getByText('Your vote was not sent')).toBeTruthy()
    expect(screen.queryByTestId('retry-vote')).toBeNull()
  })
})

describe('Ballot, a queued vote', () => {
  beforeEach(() => {
    window.localStorage.clear()
    waitStored.mockReset()
  })

  it('follows it again after a wait that ended without an answer, until stored', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] })
    try {
      waitStored.mockRejectedValueOnce(new Error('timed out')).mockResolvedValueOnce({ state: 'stored' })
      saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, pkgDigest: 'dd'.repeat(32), state: 'queued' })
      show()
      expect(screen.getByTestId('code-state').getAttribute('data-state')).toBe('queued')
      await vi.advanceTimersByTimeAsync(RESUME_WAIT_MS)
      expect(waitStored).toHaveBeenCalledTimes(2)
      await vi.waitFor(() => expect(loadLastVote(window.localStorage, HUB, ID, 'v1')?.state).toBe('stored'))
      await vi.waitFor(() => expect(screen.getByTestId('code-state').getAttribute('data-state')).toBe('stored'))
    } finally {
      vi.useRealTimers()
    }
  })
})
