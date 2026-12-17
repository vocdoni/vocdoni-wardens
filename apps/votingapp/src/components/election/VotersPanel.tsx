import { Box, Button, Flex, Input, Link, Stack, Table, Tag, Text } from '@chakra-ui/react'
import { useQueryClient } from '@tanstack/react-query'
import { serializeReceipt, type CastStage } from '@vocdoni/wardens-sdk'
import { useState } from 'react'
import { LuDices, LuExternalLink, LuSend } from 'react-icons/lu'
import { actionErrorText } from '~api/actionErrors'
import { HashDisplay } from '~components/shared/HashDisplay'
import { Notice } from '~components/shared/Notice'
import { PageSection } from '~components/shared/PageSection'
import { toaster } from '~components/ui/toaster'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { useHub } from '~contexts/HubContext'
import { withSigningSdk, type Anchor } from '~sdk/signers'
import { parseVotes, randomVotes, withCast, type StoredElection, type StoredVoter } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'
import type { ElectionState } from '~types/api'

const STAGES: Record<CastStage, string> = {
  'key-set': 'Checking the key set',
  policy: 'Reading the policy',
  weight: 'Reading the census weight',
  building: 'Sharing and sealing the ballot',
  proving: 'Proving the ballot',
  signing: 'Signing',
  submitting: 'Sending to the hub',
  retrying: 'Retrying',
  recasting: 'Signing again at a later time',
  certifying: 'Checking the custody certificate',
}

interface RowState {
  busy?: boolean
  stage?: string
  error?: string
}

interface Props {
  stored: StoredElection
  state: ElectionState | undefined
  anchor: Anchor | undefined
}

const medium = { base: 'none', md: 'table-cell' } as const

/** The voters this browser holds keys for, each with a ballot to fill and cast. */
export const VotersPanel = ({ stored, state, anchor }: Props) => {
  const { hubUrl } = useHub()
  const { update } = useStoredElections()
  const queryClient = useQueryClient()
  const explorer = explorerLinks(readExplorerUrl())
  const [drafts, setDrafts] = useState<Record<number, string[]>>({})
  const [rows, setRows] = useState<Record<number, RowState>>({})
  const [allBusy, setAllBusy] = useState(false)

  const open = state === 'ready'
  const draftOf = (i: number) => drafts[i] ?? Array.from({ length: stored.numFields }, () => '0')
  const setRow = (i: number, change: RowState) => setRows((r) => ({ ...r, [i]: { ...r[i], ...change } }))

  const cast = async (i: number, voter: StoredVoter, raw: string[]) => {
    if (!anchor) return
    const parsed = parseVotes(raw, stored.numFields, stored.maxValue)
    if ('error' in parsed) {
      setRow(i, { error: `Not sent: ${parsed.error}.` })
      return
    }
    setRow(i, { busy: true, error: undefined, stage: 'Starting' })
    try {
      const result = await withSigningSdk(hubUrl, anchor, voter.seed, (sdk) =>
        sdk.castBallot(
          { electionId: stored.electionId, votes: parsed.votes, expectedParamsHex: stored.paramsHex },
          { onProgress: (p) => setRow(i, { stage: STAGES[p.stage] ?? p.stage }) }
        )
      )
      update(hubUrl, stored.electionId, (e) =>
        withCast(e, i, {
          pkgDigest: result.pkgDigest,
          castAt: result.castAt,
          status: result.status,
          batchNo: result.batchNo,
          votes: raw.map((v) => v.trim()),
          receipt: serializeReceipt(result.receipt),
          recast: result.recast,
        })
      )
      toaster.create({
        type: 'success',
        title: `${voter.name} voted`,
        description: result.status === 'logged' ? `Logged in batch ${result.batchNo ?? '?'}.` : 'Held in quarantine by the hub.',
      })
      void queryClient.invalidateQueries({ queryKey: [hubUrl, 'election', stored.electionId] })
    } catch (err) {
      setRow(i, { error: actionErrorText(err) })
    } finally {
      setRow(i, { busy: false, stage: undefined })
    }
  }

  // One at a time: each cast runs a signing SDK of its own, and the hub batches what arrives.
  const castAllRandom = async () => {
    setAllBusy(true)
    try {
      for (const [i, voter] of stored.voters.entries()) {
        const raw = randomVotes(stored.numFields, stored.maxValue)
        setDrafts((d) => ({ ...d, [i]: raw }))
        await cast(i, voter, raw)
      }
    } finally {
      setAllBusy(false)
    }
  }

  return (
    <PageSection
      title='Voters'
      subtitle='Each row is a voter in the census whose key this browser holds. A voter may vote again; the latest cast counts.'
      right={
        stored.voters.length > 0 && (
          <Button size='xs' variant='outline' onClick={() => void castAllRandom()} disabled={!open || !anchor || allBusy} loading={allBusy}>
            <LuDices /> Cast random ballots for everyone
          </Button>
        )
      }
    >
      {!anchor && (
        <Box mb={4}>
          <Notice status='warning' title='A trusted-wardens list is needed to vote'>
            A ballot is built only after the hub’s key set is checked against the list. Set one in the hub menu.
          </Notice>
        </Box>
      )}
      {stored.voters.length === 0 ? (
        <Text fontSize='sm' color='fg.muted'>
          This election’s census has only external voter ids; their keys are elsewhere.
        </Text>
      ) : (
        <Table.ScrollArea>
          <Table.Root size='sm' variant='outline' aria-label='Voters'>
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeader>Voter</Table.ColumnHeader>
                <Table.ColumnHeader>Ballot</Table.ColumnHeader>
                <Table.ColumnHeader display={medium}>Last cast</Table.ColumnHeader>
                <Table.ColumnHeader />
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {stored.voters.map((voter, i) => {
                const row = rows[i] ?? {}
                const draft = draftOf(i)
                const last = voter.lastCast
                return (
                  <Table.Row key={voter.voterId}>
                    <Table.Cell verticalAlign='top'>
                      <Text fontWeight='bold' fontSize='sm'>
                        {voter.name}
                      </Text>
                      <HashDisplay value={voter.voterId} copyLabel='Voter id' left={6} right={4} />
                    </Table.Cell>
                    <Table.Cell verticalAlign='top'>
                      <Flex gap={2} wrap='wrap'>
                        {stored.fieldNames.map((name, f) => (
                          <Box key={f}>
                            <Text fontSize='xs' color='fg.muted' mb={0.5} truncate maxW='120px' title={name}>
                              {name}
                            </Text>
                            <Input
                              size='sm'
                              w='72px'
                              inputMode='numeric'
                              value={draft[f] ?? '0'}
                              aria-label={`${voter.name}, ${name}`}
                              disabled={!open || row.busy || allBusy}
                              onChange={(e) => {
                                const next = [...draft]
                                next[f] = e.target.value
                                setDrafts((d) => ({ ...d, [i]: next }))
                              }}
                            />
                          </Box>
                        ))}
                      </Flex>
                      {row.stage && (
                        <Text fontSize='xs' color='fg.muted' mt={1} role='status'>
                          {row.stage}…
                        </Text>
                      )}
                      {row.error && (
                        <Text fontSize='xs' color='red.fg' mt={1} role='alert'>
                          {row.error}
                        </Text>
                      )}
                    </Table.Cell>
                    <Table.Cell verticalAlign='top' display={medium}>
                      {last ? (
                        <Stack gap={1}>
                          <Flex gap={2} align='center' wrap='wrap'>
                            <Tag.Root colorPalette={last.status === 'logged' ? 'green' : 'yellow'} size='sm'>
                              <Tag.Label>{last.status === 'logged' ? `Logged, batch ${last.batchNo ?? '?'}` : 'Quarantined'}</Tag.Label>
                            </Tag.Root>
                            {last.recast && (
                              <Tag.Root colorPalette='gray' size='sm' variant='outline' title='Signed again after the hub reported an earlier ballot with a later cast time'>
                                <Tag.Label>Recast</Tag.Label>
                              </Tag.Root>
                            )}
                          </Flex>
                          <Text fontSize='xs' color='fg.muted'>
                            Votes {last.votes.join(', ')}
                          </Text>
                          <Flex gap={2} align='center' wrap='wrap'>
                            <HashDisplay value={last.pkgDigest} copyLabel='Package digest' left={6} right={4} />
                            <Link href={explorer.ballot(stored.electionId, last.pkgDigest)} target='_blank' rel='noreferrer' fontSize='xs' variant='plain'>
                              Ballot <LuExternalLink />
                            </Link>
                            <Link href={explorer.receipt(stored.electionId, last.pkgDigest)} target='_blank' rel='noreferrer' fontSize='xs' variant='plain'>
                              Check receipt <LuExternalLink />
                            </Link>
                          </Flex>
                        </Stack>
                      ) : (
                        <Text fontSize='xs' color='fg.muted'>
                          Has not voted from here
                        </Text>
                      )}
                    </Table.Cell>
                    <Table.Cell verticalAlign='top' textAlign='end'>
                      <Button
                        size='xs'
                        onClick={() => void cast(i, voter, draft)}
                        disabled={!open || !anchor || row.busy || allBusy}
                        loading={row.busy}
                        aria-label={`Cast ${voter.name}'s ballot`}
                      >
                        <LuSend /> {last ? 'Vote again' : 'Cast'}
                      </Button>
                    </Table.Cell>
                  </Table.Row>
                )
              })}
            </Table.Body>
          </Table.Root>
        </Table.ScrollArea>
      )}
      {state && state !== 'ready' && stored.voters.length > 0 && (
        <Text fontSize='xs' color='fg.muted' mt={3}>
          {state === 'key_ceremony' ? 'Voting opens once the key ceremony ends.' : 'Voting is closed.'}
        </Text>
      )}
    </PageSection>
  )
}
