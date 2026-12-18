import { Box, Flex, Link, Text } from '@chakra-ui/react'
import { Notice, RelativeTime, vizVar } from '@vocdoni/wardens-ui'
import { LuCircleMinus, LuWifi } from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { useWardenWork } from '~api/hooks'
import { electionName } from '~election/present'
import type { WardenInfo } from '~types/api'

export const wardenName = (w: Pick<WardenInfo, 'displayName' | 'wardenId'>) => w.displayName || `Warden ${w.wardenId.slice(0, 8)}`

/** What being online does and does not say, where a reader would take it for a good mark. */
export const ONLINE_MEANS =
  'Online means the hub can reach the warden at this moment. It does not show that the warden did its work correctly.'

/**
 * Online or offline, as an icon and a word: colour is never the only cue. The icon is a signal,
 * not a tick: being reachable is not a pass.
 */
export const WardenConnection = ({ connected }: { connected: boolean }) => (
  <Flex align='center' gap={1.5} data-testid='warden-connection' data-connected={String(connected)}>
    <Box fontSize='16px' lineHeight={1} style={{ color: vizVar(connected ? 'good' : 'neutral') }} aria-hidden>
      {connected ? <LuWifi /> : <LuCircleMinus />}
    </Box>
    <Text fontSize='sm'>{connected ? 'Online now' : 'Offline now'}</Text>
  </Flex>
)

/**
 * When the hub last had the warden on the line. For a warden that is away this is the last time
 * the hub recorded, not the moment it left, so it is labelled "last recorded".
 */
export const WardenSeen = ({ warden }: { warden: WardenInfo }) => {
  if (warden.connected) {
    if (warden.connectedSince === undefined) return <span data-testid='warden-seen'>not available</span>
    return (
      <span data-testid='warden-seen'>
        {warden.connectedSince === null ? 'online' : <>online since <RelativeTime value={warden.connectedSince} /></>}
      </span>
    )
  }
  if (warden.lastSeen === undefined) return <span data-testid='warden-seen'>not available</span>
  return (
    <span data-testid='warden-seen'>
      {warden.lastSeen === null ? 'not seen since the hub started' : <>last recorded <RelativeTime value={warden.lastSeen} /></>}
    </span>
  )
}

/**
 * The last result a warden helped publish, from its latest finished elections, with a link to
 * where its part can be read. Nothing is claimed for a hub that cannot list them.
 */
export const WardenWork = ({ wardenId }: { wardenId: string }) => {
  const { elections } = useWardenWork(wardenId)
  if (elections === undefined) return <span data-testid='warden-work' aria-busy='true'>…</span>
  if (elections === null) return <span data-testid='warden-work' data-work='unavailable'>Recent work: not available on this hub</span>
  if (elections.length === 0) return <span data-testid='warden-work' data-work='none'>No finished election yet</span>
  const last = elections.find((e) => e.published)
  if (!last) {
    return (
      <span data-testid='warden-work' data-work='missing'>
        Published no piece of the result in its last {elections.length === 1 ? 'finished election' : `${elections.length} finished elections`}
      </span>
    )
  }
  return (
    <span data-testid='warden-work' data-work='published'>
      Last result it helped publish:{' '}
      <Link asChild variant='plain'>
        <RouterLink to={`/elections/${last.electionId}?tab=committee`}>{electionName(last.electionId, last.title)}</RouterLink>
      </Link>
      {last.finishedAt !== undefined && (
        <>
          {' '}
          (<RelativeTime value={last.finishedAt} />)
        </>
      )}
    </span>
  )
}

/** Says that online is not a verdict, and where a warden's work is checked. */
export const OnlineNotice = () => (
  <Notice status='info' title='Online is not the same as doing the job right'>
    {ONLINE_MEANS} What each warden did is on every election&rsquo;s Committee tab, and the check on an election&rsquo;s
    page verifies the wardens&rsquo; signatures in your browser.
  </Notice>
)
