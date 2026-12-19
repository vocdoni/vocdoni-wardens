import { Box, Button, Code, Heading, Input, Stack, Table, Text } from '@chakra-ui/react'
import { useQuery } from '@tanstack/react-query'
import {
  ExplorerApi,
  decodeReceiptCode,
  fetchGroup,
  isId,
  verifyGroup,
  type GroupReport,
} from '@vocdoni/wardens-sdk'
import { Notice, PageHeader, PageSection, QueryError, retryQuery as retry, useHub } from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { Link as RouterLink, useLocation, useParams, useSearchParams } from 'react-router'
import { digestOrigin, servedSum, shardOfElection, shardRow, siteHub, type ShardRow } from '~group/present'
import { verifierRuntime } from '~verify/runtime'

/**
 * A group of shard elections (SPEC.md "Election groups"): the manifest the link pins
 * (`?digest=`), checked in WASM, then each shard as its own hub serves it. Hub-reported until
 * "Verify group" runs the whole check.
 */
const GroupDetailPage = () => {
  const groupId = (useParams().groupId ?? '').toLowerCase()
  const [search] = useSearchParams()
  const digest = (search.get('digest') ?? '').toLowerCase()
  const { hubUrl, hubs, sdk, trust } = useHub()
  const pinned = isId(groupId) && isId(digest)
  const origin = digestOrigin(useLocation().search)
  // Only hubs of this site are contacted, unless the reader allows the manifest's others.
  const configured = [...new Set([hubUrl, ...hubs.map((h) => h.url)])]
  const [anyHub, setAnyHub] = useState(false)
  const runtime = verifierRuntime()

  const served = useQuery({
    queryKey: [hubUrl, 'group-objects', groupId],
    queryFn: ({ signal }) => sdk.api.groups.get(groupId, { signal }),
    enabled: isId(groupId),
    retry,
  })
  const group = useQuery({
    queryKey: [hubUrl, 'group', groupId, digest],
    queryFn: ({ signal }) => fetchGroup(hubUrl, groupId, digest, { signal, runtime }),
    enabled: pinned,
    retry: false,
  })
  const rows = useQuery({
    queryKey: ['group-shards', groupId, digest, anyHub],
    enabled: Boolean(group.data),
    queryFn: async ({ signal }): Promise<ShardRow[]> => {
      const g = group.data!
      return Promise.all(
        g.shards.map(async (_, i) => {
          const now = g.current[i]
          if (!now) return shardRow(g, i, null, null, null)
          const urls = anyHub ? now.urls : [siteHub(now.urls, configured)].filter((u): u is string => u !== null)
          if (urls.length === 0) return shardRow(g, i, null, null, `${now.urls[0] ?? ''}: not a hub of this site`)
          let last = 'unreachable'
          for (const url of urls) {
            try {
              const api = new ExplorerApi({ hubUrl: url })
              const detail = await api.elections.get(now.electionId, { signal })
              const result = await api.elections.result(now.electionId, { signal }).catch(() => null)
              return shardRow(g, i, detail, result, result ? null : 'result embargoed until the end')
            } catch (err) {
              last = err instanceof Error ? err.message : 'unreachable'
            }
          }
          return shardRow(g, i, null, null, last)
        }),
      )
    },
  })

  const [code, setCode] = useState('')
  const [codeAnswer, setCodeAnswer] = useState<string | null>(null)
  const resolve = async () => {
    if (!group.data) return
    try {
      const { electionId } = await decodeReceiptCode(code.trim(), { runtime })
      const i = shardOfElection(group.data, electionId)
      setCodeAnswer(
        i === null
          ? 'This code is not of an election in this group.'
          : `Shard ${i + 1}: check it on its hub, ${group.data.current[i]?.urls[0] ?? ''}.`,
      )
    } catch {
      setCodeAnswer('This is not a verification code.')
    }
  }

  const [report, setReport] = useState<GroupReport | null>(null)
  const [checking, setChecking] = useState(false)
  const anchor = trust.resolved.status === 'ready' ? trust.resolved.text : null
  const check = async () => {
    if (!anchor) return
    setChecking(true)
    try {
      setReport(await verifyGroup(hubUrl, groupId, digest, anchor, { runtime, allowedHubs: anyHub ? undefined : configured }))
    } finally {
      setChecking(false)
    }
  }

  if (!isId(groupId)) return <Notice status='warning'>This is not a group id.</Notice>
  const sum = rows.data ? servedSum(rows.data) : null
  return (
    <Stack gap={6} data-testid='group-page'>
      <PageHeader title='Group of elections' />
      <Text fontSize='sm' color='fg.muted'>
        Group <Code>{groupId}</Code>
      </Text>
      {pinned && (
        <Box fontSize='sm' data-testid='group-digest'>
          Manifest digest <Code wordBreak='break-all'>{digest}</Code>{' '}
          {origin === 'hub' ? 'hub-supplied, not pinned by you: ' : ''}compare with the digest the organizer published.
        </Box>
      )}
      {!pinned && (
        <PageSection title='Manifests this hub holds'>
          {served.isError && <QueryError error={served.error} onRetry={() => void served.refetch()} />}
          {served.data === null && <Text>This hub holds no manifest of this group.</Text>}
          <Text fontSize='sm' color='fg.muted' mb={2}>
            Open the one whose digest the organizer published: a hub can hold several.
          </Text>
          {served.data?.manifests.map((m) => (
            <Box key={m.manifestDigest}>
              <RouterLink to={`/groups/${groupId}?digest=${m.manifestDigest}&from=hub`}>
                <Code>{m.manifestDigest}</Code>
              </RouterLink>{' '}
              {m.shards.length} shards, {m.rule} rule
            </Box>
          ))}
        </PageSection>
      )}
      {pinned && group.isError && (
        <Notice status='error' title='The pinned manifest does not check'>
          {group.error instanceof Error ? group.error.message : 'unknown error'}
        </Notice>
      )}
      {group.data && (
        <PageSection title={`${group.data.shards.length} shards, ${group.data.rule} rule`}>
          <Table.Root size='sm' data-testid='group-shards'>
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeader>Shard</Table.ColumnHeader>
                <Table.ColumnHeader>Election</Table.ColumnHeader>
                <Table.ColumnHeader>State</Table.ColumnHeader>
                <Table.ColumnHeader>Ballots</Table.ColumnHeader>
                <Table.ColumnHeader>Voters</Table.ColumnHeader>
                <Table.ColumnHeader>Tally</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {(rows.data ?? []).map((r) => (
                <Table.Row key={r.index} data-testid='group-shard'>
                  <Table.Cell>
                    {r.index + 1}
                    {r.attempt > 0 ? ` (rerun ${r.attempt})` : ''}
                  </Table.Cell>
                  <Table.Cell>
                    <Code>{r.electionId.slice(0, 12)}</Code>
                  </Table.Cell>
                  <Table.Cell>{r.state ?? '—'}</Table.Cell>
                  <Table.Cell>{r.ballots ?? '—'}</Table.Cell>
                  <Table.Cell>{r.size}</Table.Cell>
                  <Table.Cell>{r.tally ? r.tally.join(' / ') : (r.note ?? '—')}</Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
          {!anyHub && (rows.data ?? []).some((r) => r.note?.endsWith('not a hub of this site')) && (
            <Button size='xs' variant='outline' mt={2} onClick={() => setAnyHub(true)}>
              Contact the other hubs the manifest lists
            </Button>
          )}
          {sum && sum.shards > 0 && (
            <Text mt={3} fontSize='sm' data-testid='group-served-sum'>
              Sum as served by {sum.shards} of {group.data.shards.length} shards:{' '}
              {sum.totals.map(String).join(' / ')}. Hub-reported: run "Verify group".
            </Text>
          )}
        </PageSection>
      )}
      {group.data && (
        <PageSection title='Verify'>
          <Stack gap={3}>
            <Box>
              <Button size='sm' onClick={() => void check()} disabled={!anchor || checking} loading={checking}>
                Verify group
              </Button>
              {!anchor && (
                <Text fontSize='sm' color='fg.muted' mt={1}>
                  Choose a trusted wardens list first.
                </Text>
              )}
            </Box>
            {report && (
              <Box data-testid='group-report'>
                <Text>Verdict: {report.verdict}</Text>
                {report.error && <Text>Error: {report.error}</Text>}
                {report.verdict === 'incomplete' && (
                  <Text fontSize='sm'>Partial: the totals below cover only some shards; they are not the result.</Text>
                )}
                <Code display='block' whiteSpace='pre-wrap' fontSize='xs'>
                  {JSON.stringify(report.outcome, null, 2)}
                </Code>
              </Box>
            )}
            <Heading as='h3' size='sm'>
              Find a ballot
            </Heading>
            <Box display='flex' gap={2}>
              <Input size='sm' value={code} onChange={(e) => setCode(e.target.value)} placeholder='Verification code' />
              <Button size='sm' onClick={() => void resolve()}>
                Find
              </Button>
            </Box>
            {codeAnswer && <Text data-testid='group-code-answer'>{codeAnswer}</Text>}
          </Stack>
        </PageSection>
      )}
    </Stack>
  )
}

export default GroupDetailPage
