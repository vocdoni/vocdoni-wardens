import { Box, Button, Flex, Grid, Link, Skeleton, Stack, Tag, Text } from '@chakra-ui/react'
import { isId } from '@vocdoni/wardens-sdk'
import { LuFileCheck } from 'react-icons/lu'
import { Link as RouterLink, useParams } from 'react-router'
import { describeError } from '~api/errors'
import { useBallot, useElection } from '~api/hooks'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { HashDisplay } from '~components/shared/HashDisplay'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { BallotFlags } from '~components/shared/Tags'
import { TechnicalDetails, TechnicalField } from '~components/shared/TechnicalDetails'
import { useHub } from '~contexts/HubContext'
import { BALLOT_STATUS, fateText } from '~components/election/ballotFate'
import { ElectionBreadcrumb, ElectionMissing } from '~components/election/ElectionChrome'
import { bytes, decimal, utc } from '~utils/format'

const BallotDetailPage = () => {
  const { electionId = '', pkgDigest = '' } = useParams()
  const { hubUrl } = useHub()
  const valid = isId(electionId) && isId(pkgDigest)
  const election = useElection(valid ? electionId : undefined)
  const q = useBallot(valid ? electionId : undefined, valid ? pkgDigest : undefined)
  const ballot = q.data

  if (!valid) return <ElectionMissing reason='This address does not name a ballot: ids are 64 hexadecimal characters.' />
  if (q.isError) {
    return describeError(q.error, hubUrl).notFound ? (
      <ElectionMissing reason='The hub does not know this election, so it cannot say anything about the ballot.' />
    ) : (
      <QueryError error={q.error} onRetry={() => void q.refetch()} />
    )
  }
  if (!ballot) {
    return (
      <Stack gap={4} aria-busy='true' aria-label='Loading ballot'>
        <Skeleton height='40px' width='40%' />
        <Skeleton height='180px' />
      </Stack>
    )
  }

  const status = BALLOT_STATUS[ballot.status] ?? BALLOT_STATUS.unknown
  const committee = election.data?.committee

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        breadcrumb={<ElectionBreadcrumb electionId={electionId} tail='Ballot' />}
        title='Ballot'
        badges={
          <Flex gap={2} wrap='wrap' data-testid='ballot-status' data-status={ballot.status}>
            <Tag.Root colorPalette={status.palette}>
              <Tag.Label>{status.label}</Tag.Label>
            </Tag.Root>
            {ballot.status === 'logged' && (
              <BallotFlags superseded={ballot.superseded} excluded={ballot.excluded} counted={ballot.counted} />
            )}
          </Flex>
        }
        subtitle={<HashDisplay value={pkgDigest.toLowerCase().replace(/^0x/, '')} full copyLabel='Package digest' fontSize='sm' />}
        actions={
          <Button asChild size='sm'>
            <RouterLink to={{ pathname: '/verify', hash: `#${electionId}/${pkgDigest}` }}>
              <LuFileCheck /> Check this receipt
            </RouterLink>
          </Button>
        }
      />

      <PageSection title='What the hub reports' right={<HubReported />}>
        <Text data-testid='ballot-fate'>{fateText(ballot)}</Text>
        <Text fontSize='sm' color='fg.muted' mt={2}>
          This is the hub’s account. To check it against the wardens you trust, use “Check this receipt”. A ballot’s
          content is never published: nobody can read how this voter voted.
        </Text>
      </PageSection>

      {ballot.status === 'logged' && (
        <PageSection title='In the log' right={<HubReported />}>
          <DetailGrid>
            <DetailRow label='Position'>
              <Link asChild variant='plain'>
                <RouterLink to={`/elections/${electionId}/batches/${ballot.batchNo}`}>Batch {ballot.batchNo}</RouterLink>
              </Link>
              , position {ballot.position}
            </DetailRow>
            <DetailRow label='Cast at (signed by the voter)'>{utc(ballot.castAt)}</DetailRow>
            <DetailRow label='Package size'>{bytes(ballot.sizeBytes)}</DetailRow>
            <DetailRow label='Voter id'>
              <HashDisplay value={ballot.voterId} copyLabel='Voter id' left={12} right={8} />
            </DetailRow>
            {ballot.header && <DetailRow label='Weight'>{decimal(ballot.header.weight)}</DetailRow>}
          </DetailGrid>
          <Box mt={4}>
            <TechnicalDetails title='Header and per-warden digests'>
              {ballot.header && (
                <TechnicalField label='Package nonce'>
                  <HashDisplay value={ballot.header.nonce} full copyLabel='Package nonce' />
                </TechnicalField>
              )}
              {(ballot.cds ?? []).map((cd, i) => (
                <TechnicalField key={cd} label={`Ciphertext digest for ${committee?.[i]?.displayName || `warden ${i}`}`}>
                  <HashDisplay value={cd} full copyLabel='Ciphertext digest' />
                </TechnicalField>
              ))}
              <Text fontSize='xs' color='fg.muted'>
                These are digests. The ciphertexts they commit to are delivered to each warden privately and are never
                served.
              </Text>
            </TechnicalDetails>
          </Box>
        </PageSection>
      )}

      {ballot.status === 'rejected' && (
        <PageSection title='Rejection' right={<HubReported />}>
          <DetailGrid columns={{ base: 1, md: 2 }}>
            <DetailRow label='Rejected by'>
              {typeof ballot.rejectedBy === 'number'
                ? committee?.[ballot.rejectedBy]?.displayName || `warden ${ballot.rejectedBy}`
                : '—'}
            </DetailRow>
            <DetailRow label='Complaint proof digest'>
              <HashDisplay value={ballot.complaintProofDigest} copyLabel='Complaint proof digest' left={12} right={8} />
            </DetailRow>
          </DetailGrid>
        </PageSection>
      )}
    </Grid>
  )
}

export default BallotDetailPage
