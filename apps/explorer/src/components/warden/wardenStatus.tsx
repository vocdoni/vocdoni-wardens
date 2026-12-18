import { Box, Flex, Text } from '@chakra-ui/react'
import { RelativeTime, vizVar } from '@vocdoni/wardens-ui'
import { LuCircleCheck, LuCircleMinus } from 'react-icons/lu'
import type { WardenInfo } from '~types/api'

export const wardenName = (w: Pick<WardenInfo, 'displayName' | 'wardenId'>) => w.displayName || `Warden ${w.wardenId.slice(0, 8)}`

/** Connected or offline, as an icon and a word: colour is never the only cue. */
export const WardenConnection = ({ connected }: { connected: boolean }) => (
  <Flex align='center' gap={1.5} data-testid='warden-connection' data-connected={String(connected)}>
    <Box fontSize='16px' lineHeight={1} style={{ color: vizVar(connected ? 'good' : 'neutral') }} aria-hidden>
      {connected ? <LuCircleCheck /> : <LuCircleMinus />}
    </Box>
    <Text fontSize='sm'>{connected ? 'Connected' : 'Offline'}</Text>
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
        {warden.connectedSince === null ? 'connected' : <>connected since <RelativeTime value={warden.connectedSince} /></>}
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
