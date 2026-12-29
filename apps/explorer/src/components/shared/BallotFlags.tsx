import { Tag } from '@chakra-ui/react'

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
