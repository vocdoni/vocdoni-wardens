import { Tag } from '@chakra-ui/react'
import type { ElectionState } from '@vocdoni/wardens-sdk'

type Palette = 'green' | 'yellow' | 'red' | 'orange' | 'blue' | 'gray' | 'purple'

const STATES: Record<ElectionState, { label: string; palette: Palette }> = {
  key_ceremony: { label: 'Key ceremony', palette: 'orange' },
  ready: { label: 'Voting open', palette: 'green' },
  closing: { label: 'Closing', palette: 'yellow' },
  tallying: { label: 'Tallying', palette: 'blue' },
  finished: { label: 'Finished', palette: 'green' },
  failed: { label: 'Failed', palette: 'red' },
}

const FAILURES: Record<string, string> = {
  ceremony_timeout: 'key ceremony timed out',
  tally_timeout: 'tally timed out',
  inconsistent: 'partial sums disagree',
}

export const stateLabel = (state: ElectionState) => STATES[state]?.label ?? state
export const failureLabel = (failure?: string | null) => (failure ? (FAILURES[failure] ?? failure) : undefined)

export const ElectionStateTag = ({ state, failure }: { state: ElectionState; failure?: string | null }) => {
  const meaning = STATES[state] ?? { label: state, palette: 'gray' as Palette }
  const reason = failureLabel(failure)
  return (
    <Tag.Root colorPalette={meaning.palette} title={state}>
      <Tag.Label>{reason ? `${meaning.label}: ${reason}` : meaning.label}</Tag.Label>
    </Tag.Root>
  )
}

/** Kept only until the explorer stops importing it: every election is verified. */
export const ModeTag = ({ verified }: { verified: boolean }) => (
  <Tag.Root colorPalette={verified ? 'purple' : 'gray'} variant={verified ? 'subtle' : 'outline'}>
    <Tag.Label>{verified ? 'Verified mode' : 'Stock'}</Tag.Label>
  </Tag.Root>
)
