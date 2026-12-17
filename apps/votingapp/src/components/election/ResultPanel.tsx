import { Box, Button, Flex, Progress, Stack, Text } from '@chakra-ui/react'
import { LuExternalLink } from 'react-icons/lu'
import { useResult } from '~api/hooks'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageSection } from '~components/shared/PageSection'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import type { StoredElection } from '~store/elections'
import { decimal } from '~utils/format'

/** The published tally per field, as the hub reports it. The explorer's verifier is the check. */
export const ResultPanel = ({ stored }: { stored: StoredElection }) => {
  const q = useResult(stored.electionId)
  const explorer = explorerLinks(readExplorerUrl())
  const tally = q.data?.tally ?? null
  const max = tally ? tally.reduce((m, v) => (BigInt(v) > m ? BigInt(v) : m), 0n) : 0n

  return (
    <PageSection
      title='Result'
      subtitle='The sum of every counted ballot, per field.'
      right={
        <Button asChild size='xs' variant='outline'>
          <a href={explorer.election(stored.electionId)} target='_blank' rel='noreferrer'>
            Verify in the explorer <LuExternalLink />
          </a>
        </Button>
      }
    >
      {q.isError ? (
        <QueryError error={q.error} onRetry={() => void q.refetch()} />
      ) : !tally ? (
        <Text fontSize='sm' color='fg.muted' role='status'>
          {q.data?.state === 'failed' ? 'The election failed: there is no result.' : 'The wardens are publishing their partial sums; the tally is not out yet.'}
        </Text>
      ) : (
        <Stack gap={3}>
          {tally.map((value, i) => {
            const share = max > 0n ? Number((BigInt(value) * 1000n) / max) / 10 : 0
            return (
              <Box key={i}>
                <Flex justify='space-between' gap={3} mb={1}>
                  <Text fontSize='sm' fontWeight='bold' truncate>
                    {stored.fieldNames[i] ?? `Field ${i + 1}`}
                  </Text>
                  <Text fontSize='sm' fontVariantNumeric='tabular-nums'>
                    {decimal(value)}
                  </Text>
                </Flex>
                <Progress.Root value={share} size='sm' colorPalette='green' aria-label={`${stored.fieldNames[i] ?? `Field ${i + 1}`}: ${value}`}>
                  <Progress.Track>
                    <Progress.Range />
                  </Progress.Track>
                </Progress.Root>
              </Box>
            )
          })}
          <Flex justify='space-between' align='center' gap={2} wrap='wrap'>
            <HubReported />
            {q.data?.consistency && (
              <Text fontSize='xs' color='fg.muted'>
                {q.data.consistency === 'consistent' ? 'The wardens’ partial sums agree.' : 'No cross-check between partial sums.'}
              </Text>
            )}
          </Flex>
        </Stack>
      )}
    </PageSection>
  )
}
