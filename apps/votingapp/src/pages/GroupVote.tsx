import { Box, Heading, Skeleton, Stack, Text } from '@chakra-ui/react'
import { useQuery } from '@tanstack/react-query'
import { GroupClient, isId } from '@vocdoni/wardens-sdk'
import { useHub } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import { Navigate, useLocation, useParams } from 'react-router'
import { VoterShell } from '~components/voter/VoterShell'
import { HUB_REFUSED, hubQuery, readHubParam } from '~config/hubParam'
import { linkShard, saveGroupContext, shardHub } from '~lib/group'
import { defaultHub } from '~sdk/defaultHub'
import { keyOfSeed } from '~sdk/signers'
import { seedFromFragment } from '~store/voter'

const Message = ({ title, children }: { title: string; children?: ReactNode }) => (
  <VoterShell>
    <Box py={{ base: 6, md: 10 }} data-testid='voter-message'>
      <Heading as='h1' size='2xl' mb={3}>
        {title}
      </Heading>
      <Box color='fg.muted'>{children}</Box>
    </Box>
  </VoterShell>
)

/**
 * `/vote/g/:groupId/:manifestDigest?hub=<hint>#<key>` (SPEC.md "Election groups"): the hint only
 * reads the manifest, which counts with the pinned digest and its signature; then the voter's
 * shard, its current election and a hub of this site, and on to the usual voter page.
 */
const GroupVotePage = () => {
  const params = useParams()
  const groupId = (params.groupId ?? '').toLowerCase()
  const manifestDigest = (params.manifestDigest ?? '').toLowerCase()
  const { hubUrl, hubs } = useHub()
  const { search, hash } = useLocation()
  const configured = [...hubs.map((h) => h.url), defaultHub()]
  const hint = readHubParam(search, configured, hubUrl)
  const seed = seedFromFragment(hash)
  const valid = isId(groupId) && isId(manifestDigest)
  const hintUrl = hint.status === 'switch' ? hint.url : hubUrl

  const target = useQuery({
    queryKey: ['group-target', hintUrl, groupId, manifestDigest, seed],
    enabled: valid && hint.status !== 'refused' && Boolean(seed),
    retry: false,
    staleTime: Infinity,
    queryFn: async () => {
      const client = await GroupClient.fetch(hintUrl, groupId, manifestDigest)
      const { voterId } = await keyOfSeed(seed as string)
      const shard = linkShard(client.group, await client.shardFor(voterId), search)
      if (shard === null) return { error: 'This link names no shard of the group.' }
      const now = client.clientFor(shard)
      if (!now) return { error: 'The reruns of your shard disagree: do not vote, tell the organizer.' }
      const hub = shardHub(now.urls, configured)
      if (!hub) return { error: HUB_REFUSED }
      saveGroupContext(window.sessionStorage, now.electionId, {
        groupId,
        manifestDigest,
        shard,
        shards: client.group.shards.length,
        hub,
      })
      return { electionId: now.electionId, hub }
    },
  })

  if (!valid) return <Message title='This link is not complete'>Open the link again exactly as you received it.</Message>
  if (hint.status === 'refused') return <Message title={HUB_REFUSED}>Ask the organizer for a link made on this site.</Message>
  if (!seed) return <Message title='Open your personal link to vote'>The link must be whole, including everything after the # sign.</Message>
  if (target.isError) {
    return (
      <Message title='This group could not be checked'>
        <Text>Its manifest is not the one the link pins, or the hub does not serve it.</Text>
      </Message>
    )
  }
  const t = target.data
  if (!t) {
    return (
      <VoterShell>
        <Stack gap={4} aria-busy='true' aria-label='Finding your vote'>
          <Skeleton height='40px' width='70%' />
          <Skeleton height='220px' />
        </Stack>
      </VoterShell>
    )
  }
  if ('error' in t) return <Message title='You cannot vote from this link'>{t.error}</Message>
  return <Navigate replace to={`/vote/${t.electionId}${hubQuery(t.hub, defaultHub())}#${seed}`} />
}

export default GroupVotePage
