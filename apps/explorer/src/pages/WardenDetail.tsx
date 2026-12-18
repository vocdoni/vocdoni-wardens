import { Grid, Link, SimpleGrid, Skeleton, Stack, Text } from '@chakra-ui/react'
import { isId, normalizeId } from '@vocdoni/wardens-sdk'
import { count, EmptyState, HashDisplay, PageHeader, PageSection, QueryError, RelativeTime, Term } from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { LuActivity, LuClock, LuLandmark, LuListChecks } from 'react-icons/lu'
import { Link as RouterLink, useParams } from 'react-router'
import { useWarden, useWardenElections, useWardenParts, useWardens, type WardenPart } from '~api/hooks'
import { ElectionsTable } from '~components/election/ElectionsTable'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { Figure } from '~components/shared/Figure'
import { PaginationControls } from '~components/shared/PaginationControls'
import { HubSays } from '~components/shared/HubSays'
import { OnlineNotice, wardenName, WardenWork } from '~components/warden/wardenStatus'
import { TrustedTag, useTrustedKeys } from '~pages/Wardens'

// Each row costs two requests, so the page is short.
const PAGE = 5

/** A warden's part in one election, in a few words. */
export const partLabel = (part: WardenPart | undefined): string => {
  if (!part) return '…'
  if (part.abstained) return 'Abstained from the count'
  if (part.published) return 'Published its piece of the result'
  switch (part.state) {
    case 'key_ceremony':
      return 'Preparing its key'
    case 'ready':
      return 'Storing ballots'
    case 'closing':
      return 'Agreeing on the counted ballots'
    case 'tallying':
      return 'Its piece of the result is not published yet'
    case 'finished':
      return 'Published no piece of the result'
    default:
      return 'Election failed'
  }
}

const Missing = ({ reason }: { reason: string }) => (
  <EmptyState title='No such warden on this hub' hint={reason}>
    <Link asChild variant='plain'>
      <RouterLink to='/wardens'>See all wardens</RouterLink>
    </Link>
  </EmptyState>
)

const WardenDetailPage = () => {
  const { wardenId: raw = '' } = useParams()
  const valid = isId(raw)
  const wardenId = valid ? normalizeId(raw) : ''
  const one = useWarden(valid ? wardenId : undefined)
  // A hub without the warden route still lists it: the page then shows what the list has.
  const list = useWardens()
  const [page, setPage] = useState(0)
  const elections = useWardenElections(wardenId, page, PAGE, valid)
  const ids = elections.data?.elections.map((e) => e.electionId) ?? []
  const parts = useWardenParts(ids, wardenId)
  const trusted = useTrustedKeys()

  if (!valid) return <Missing reason='A warden id is 64 hexadecimal characters.' />
  if (one.isError) return <QueryError error={one.error} onRetry={() => void one.refetch()} />
  const warden = one.data ?? list.data?.wardens.find((w) => w.wardenId === wardenId)
  if (!warden) {
    if (one.isPending || list.isPending) {
      return (
        <Stack gap={4} aria-busy='true' aria-label='Loading warden'>
          <Skeleton height='40px' width='40%' />
          <Skeleton height='140px' />
        </Stack>
      )
    }
    return <Missing reason='The hub does not know this warden. It may belong to another hub: check the hub menu in the header.' />
  }

  const seen = warden.connected ? warden.connectedSince : warden.lastSeen
  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        breadcrumb={
          <Text fontSize='sm' color='fg.muted' as='nav' aria-label='Breadcrumb'>
            <Link asChild variant='plain'>
              <RouterLink to='/wardens'>Wardens</RouterLink>
            </Link>
          </Text>
        }
        title={<span data-testid='warden-name'>{wardenName(warden)}</span>}
        subtitle={
          <Text as='span'>
            A <Term id='warden'>warden</Term>, one of the independent guardians: it holds a share of every sealed ballot
            in the elections it guards, and helps open the totals when voting closes. It can never open a ballot alone.
          </Text>
        }
        actions={<HubSays />}
      />

      <SimpleGrid columns={{ base: 2, lg: 4 }} gap={3} aria-label='Warden figures'>
        <Figure
          icon={<LuActivity />}
          label='Right now'
          value={warden.connected ? 'Online' : 'Offline'}
          help={warden.connected ? 'The hub can reach it at this moment' : 'The hub cannot reach it at this moment'}
          data-testid='warden-connected'
        />
        <Figure
          icon={<LuClock />}
          label={warden.connected ? 'Online since' : 'Last recorded'}
          value={seen === undefined ? 'not available' : seen === null ? '—' : <RelativeTime value={seen} />}
          help={
            seen === undefined
              ? 'This hub does not keep it'
              : seen === null
                ? 'Not seen since the hub started'
                : warden.connected
                  ? 'By the hub’s clock'
                  : 'The last time the hub noted it, not the moment it left'
          }
          data-testid='warden-since'
        />
        <Figure
          icon={<LuLandmark />}
          label='Elections guarded'
          value={warden.electionCount === undefined ? 'not available' : count(warden.electionCount)}
          help={<WardenWork wardenId={warden.wardenId} />}
          data-testid='warden-election-count'
        />
        <Figure
          icon={<LuListChecks />}
          label='On the trusted list'
          value={<TrustedTag trusted={trusted} slhPk={warden.slhPk} />}
          help='Whether a check on this site accepts its signatures'
        />
      </SimpleGrid>

      <OnlineNotice />

      <PageSection
        title='Elections it guards'
        subtitle='Newest first, with what this warden did in each one. Each link opens that election’s Committee tab.'
        right={<HubSays />}
      >
        {elections.isError ? (
          <Text fontSize='sm' color='fg.muted' data-testid='warden-elections-unavailable'>
            Elections of this warden: not available on this hub.
          </Text>
        ) : elections.data?.elections.length === 0 ? (
          <EmptyState py={6} title='No elections yet' hint='No election on this hub names this warden.' />
        ) : (
          <>
            <ElectionsTable
              elections={elections.data?.elections}
              loading={elections.isLoading}
              rows={PAGE}
              extra={{
                label: 'Its part',
                cell: (e) => (
                  <Link asChild variant='plain' fontSize='sm' data-testid='warden-part'>
                    <RouterLink to={`/elections/${e.electionId}?tab=committee`}>{partLabel(parts[ids.indexOf(e.electionId)]?.data)}</RouterLink>
                  </Link>
                ),
              }}
            />
            {elections.data && (
              <PaginationControls page={elections.data.pagination.currentPage} totalPages={elections.data.pagination.lastPage + 1} onChange={setPage} />
            )}
          </>
        )}
      </PageSection>

      <PageSection title='Identity' subtitle='How to recognise this warden outside this site.'>
        <DetailGrid columns={{ base: 1, md: 2 }}>
          <DetailRow label='Warden id'>
            <HashDisplay value={warden.wardenId} full copyLabel='Warden id' />
          </DetailRow>
          <DetailRow label='Public key'>
            <HashDisplay value={warden.slhPk} full copyLabel='Public key' />
          </DetailRow>
        </DetailGrid>
        <Text fontSize='sm' color='fg.muted' mt={4} maxW='3xl'>
          The public key is what a <Term id='trusted-wardens'>trusted wardens list</Term> names. Compare it with the key
          the warden itself publishes before you trust it.
        </Text>
      </PageSection>
    </Grid>
  )
}

export default WardenDetailPage
