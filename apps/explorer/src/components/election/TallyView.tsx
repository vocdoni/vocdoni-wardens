import { Box, Skeleton, Stack, Text } from '@chakra-ui/react'
import type { FieldTally } from '~api/hooks'
import { TallyList } from '~components/election/TallyList'
import { Notice } from '~components/shared/Notice'
import { TechnicalDetails } from '~components/shared/TechnicalDetails'

interface Props {
  /** The tally as published or computed: per field (stock) or per packed lane (verified). */
  tally: string[]
  fields: FieldTally
  /** Accessible name of the per-field list. */
  label: string
  /** Accessible name of the packed-lane list. */
  lanesLabel: string
  /** Who vouches for the decoded fields. */
  decodedNote: string
}

/**
 * A tally in the ballot's own fields. A verified election's is decoded from its packed lanes,
 * which stay available below; when it cannot be decoded the lanes are shown and named as such.
 */
export const TallyView = ({ tally, fields, label, lanesLabel, decodedNote }: Props) => {
  if (fields.status === 'plain') return <TallyList tally={tally} label={label} />
  if (fields.status === 'loading') {
    return (
      <Stack gap={2} aria-busy='true' aria-label='Decoding the tally'>
        <Skeleton height='24px' />
        <Skeleton height='24px' />
      </Stack>
    )
  }
  if (fields.status === 'unavailable') {
    return (
      <Stack gap={2} data-testid='tally-undecoded'>
        <Notice status='warning' title='Shown as packed lanes, not ballot fields'>
          A verified election packs its ballot fields into lanes, and {fields.reason}. The numbers below are the lane
          totals.
        </Notice>
        <TallyList tally={tally} label={lanesLabel} unit='Lane' />
      </Stack>
    )
  }
  return (
    <Box data-testid='tally-decoded' data-authenticated={String(fields.authenticated)}>
      <TallyList tally={fields.fields} label={label} />
      <Text fontSize='xs' color='fg.muted' mt={2}>
        {decodedNote}
      </Text>
      <TechnicalDetails title={`Packed lanes (${tally.length})`}>
        <Text fontSize='xs' color='fg.muted'>
          A verified election packs its {fields.fields.length} ballot fields into {tally.length}{' '}
          {tally.length === 1 ? 'lane' : 'lanes'}, up to {fields.policy.packing.slots} fields to a lane. The lanes are
          what the wardens sum and sign; the fields above are decoded from them.
        </Text>
        <TallyList tally={tally} label={lanesLabel} unit='Lane' />
      </TechnicalDetails>
    </Box>
  )
}
