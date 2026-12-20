import { Text } from '@chakra-ui/react'
import { electionTell } from '~election/present'
import type { ElectionDetail, ElectionSummary } from '~types/api'

interface Props {
  election: Pick<ElectionSummary, 'electionId' | 'start'> & Partial<Pick<ElectionDetail, 'timeline'>>
  /** Another election of the list has the same title. */
  twin?: boolean
}

/** The date and short id that tell an election from another one of the same title. */
export const ElectionTell = ({ election, twin }: Props) => {
  const tell = electionTell(election)
  return (
    <Text as='span' display='block' fontSize='xs' color='fg.muted' data-testid='election-tell'>
      {tell.when}{' '}
      <Text as='span' display='inline-block' whiteSpace='nowrap' fontSize='xs'>
        · id{' '}
        <Text as='span' fontSize='xs' fontFamily='mono' color='fg'>
          {tell.id}
        </Text>
      </Text>
      {twin && (
        <Text as='span' display='block' fontSize='xs' fontWeight='medium' color='fg' data-testid='same-title'>
          Same title as another election here: check the date and id.
        </Text>
      )}
    </Text>
  )
}
