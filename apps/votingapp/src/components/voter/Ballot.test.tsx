import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, screen } from '@testing-library/react'
import type { ElectionDetail, MetadataDocument } from '@vocdoni/wardens-sdk'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { loadLastVote, saveLastVote } from '~store/voter'
import { renderUi } from '~test/render'
import { Ballot } from './Ballot'

const HUB = 'http://localhost:8700'
const ID = 'ab'.repeat(32)

vi.mock('@vocdoni/wardens-ui', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-ui')>()),
  useHub: () => ({ hubUrl: HUB }),
}))

const doc = {
  metadata: {
    title: 'T',
    description: '',
    access: 'links',
    questions: [
      { title: 'Which piece?', description: '', type: 'single', options: [{ title: 'Ave Verum', description: '' }, { title: 'Locus Iste', description: '' }] },
    ],
  },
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
    saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, answers: [[1]], replaced: true })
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
    saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, answers: [[1]] })
    const first = show()
    expect(screen.getByTestId('sent-summary').textContent).toMatch(/Forget my choices on this device/)
    fireEvent.click(screen.getByTestId('forget-choices'))
    expect(screen.queryByTestId('sent-summary')).toBeNull()
    expect(screen.getByTestId('choices-forgotten').textContent).toMatch(/removed from this device/)
    expect(screen.getByTestId('verification-code').textContent).toContain('CODE')
    expect(loadLastVote(window.localStorage, HUB, ID, 'v1')).toEqual({ code: 'CODE', at: 1 })
    expect(window.localStorage.getItem('wardens-votingapp.voter.v1')).not.toContain('answers')
    // The next visit shows no choices, and a change of vote starts empty.
    first.unmount()
    show()
    expect(screen.queryByTestId('sent-summary')).toBeNull()
    fireEvent.click(screen.getByTestId('change-vote'))
    expect(screen.getByTestId('change-note').textContent).toBe('Answer the questions again.')
  })

  it('starts empty when the device remembers no choices, or ones that no longer fit', () => {
    saveLastVote(window.localStorage, HUB, ID, 'v1', { code: 'CODE', at: 1, answers: [[7]] })
    show()
    expect(screen.queryByTestId('sent-summary')).toBeNull()
    fireEvent.click(screen.getByTestId('change-vote'))
    expect(screen.getByTestId('change-note').textContent).toBe('Answer the questions again.')
    expect((screen.getByRole('radio', { name: /Locus Iste/ }) as HTMLInputElement).checked).toBe(false)
  })
})
