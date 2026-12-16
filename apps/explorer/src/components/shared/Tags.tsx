import { Tag } from '@chakra-ui/react'
import type { ElectionState } from '~types/api'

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

/** Verified elections carry ballot validity proofs; stock ones do not. */
export const ModeTag = ({ verified }: { verified: boolean }) => (
  <Tag.Root colorPalette={verified ? 'purple' : 'gray'} variant={verified ? 'subtle' : 'outline'}>
    <Tag.Label>{verified ? 'Verified mode' : 'Stock'}</Tag.Label>
  </Tag.Root>
)

interface FlagProps {
  superseded?: boolean
  excluded?: boolean | null
  counted?: boolean | null
}

/** The fate of a logged ballot as the hub reports it. `null` means not known yet. */
export const BallotFlags = ({ superseded, excluded, counted }: FlagProps) => (
  <>
    {counted === true && (
      <Tag.Root colorPalette='green'>
        <Tag.Label>Counted</Tag.Label>
      </Tag.Root>
    )}
    {superseded && (
      <Tag.Root colorPalette='yellow' title='The same voter cast a later ballot, which replaces this one'>
        <Tag.Label>Superseded</Tag.Label>
      </Tag.Root>
    )}
    {excluded === true && (
      <Tag.Root colorPalette='red' title='A warden reported this package as unopenable'>
        <Tag.Label>Excluded</Tag.Label>
      </Tag.Root>
    )}
    {counted === null && !superseded && excluded !== true && (
      <Tag.Root colorPalette='gray' variant='outline' title='Known once the election has finished'>
        <Tag.Label>Pending</Tag.Label>
      </Tag.Root>
    )}
  </>
)
