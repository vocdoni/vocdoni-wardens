import { Box, Button, Flex, Stack, Tag, Text } from '@chakra-ui/react'
import { useQueryClient } from '@tanstack/react-query'
import { GateClient, solveChallenge, type MetadataDocument } from '@vocdoni/wardens-sdk'
import { Notice, PageSection, toaster, useHub } from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { LuCopy, LuDices, LuDownload, LuExternalLink, LuSend } from 'react-icons/lu'
import { actionErrorText } from '~api/actionErrors'
import { Plain } from '~components/help/Plain'
import { CopyField } from '~components/voter/CopyField'
import { GATE_DOWN, gateOffer, readGateUrl } from '~config/gate'
import { hubQuery } from '~config/hubParam'
import { useGateConfig } from '~api/hooks'
import { randomAnswers } from '~lib/answers'
import type { ShareState } from '~lib/sharing'
import { defaultHub } from '~sdk/defaultHub'
import { withSigningSdk, type Anchor } from '~sdk/signers'
import { castAnswers } from '~sdk/vote'
import { linksCsv, votersToInvite, voteLink, withMailResults, type MailStatus, type StoredElection } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'

const MAIL: Record<MailStatus | 'none', { label: string; palette: 'green' | 'gray' | 'red' | 'orange' }> = {
  none: { label: 'Not sent', palette: 'gray' },
  sent: { label: 'Sent', palette: 'green' },
  failed: { label: 'Failed', palette: 'red' },
  limit: { label: 'Limit reached', palette: 'orange' },
}

const download = (name: string, text: string) => {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/csv' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

const copy = async (text: string, what: string) => {
  try {
    await navigator.clipboard.writeText(text)
    toaster.create({ type: 'success', title: `${what} copied` })
  } catch {
    toaster.create({ type: 'error', title: 'The browser did not allow copying' })
  }
}

interface Props {
  stored: StoredElection
  share: ShareState
  anchor: Anchor | undefined
  doc: MetadataDocument | undefined
}

/** How the organizer gets the vote to its voters: links to hand out, invitations to send, or one open link. */
export const SharePanel = ({ stored, share, anchor, doc }: Props) => {
  const { hubUrl } = useHub()
  const { update } = useStoredElections()
  const queryClient = useQueryClient()
  const [busy, setBusy] = useState<string>()
  const [error, setError] = useState<string>()
  const query = hubQuery(hubUrl, defaultHub())
  const origin = window.location.origin
  const linkOf = (seed?: string) => voteLink(origin, stored.electionId, query, seed)
  const gateUrl = readGateUrl()
  const gateConfig = useGateConfig(gateUrl, stored.access === 'email')
  const mailRefusal = stored.access === 'email' ? gateOffer({ gateUrl, config: gateConfig, hubUrl, pageProtocol: window.location.protocol }).email : undefined
  const open = share === 'open'
  const toInvite = votersToInvite(stored)
  const failed = stored.voters.filter((v) => v.mail === 'failed').length

  const invite = async () => {
    if (!anchor || !gateUrl || toInvite.length === 0) return
    setError(undefined)
    try {
      const gate = new GateClient({ url: gateUrl })
      const invitations = toInvite.map((v) => ({ email: v.email as string, seed: v.seed }))
      const results = await withSigningSdk(hubUrl, anchor, stored.organizer.seed, async (sdk) => {
        // The gate refuses an election that is not ready; waiting here covers a state that just changed.
        setBusy('Waiting for voting to open')
        await sdk.waitForReady(stored.electionId, { timeoutMs: 120_000 })
        setBusy('Signing the list')
        const signature = await sdk.organizer.signGateInvitations(stored.electionId, invitations)
        setBusy('Checking you are not a robot')
        const solution = await solveChallenge(await gate.challenge())
        setBusy('Sending the invitations')
        return gate.sendInvitations({ electionId: stored.electionId, solution, invitations, signature })
      })
      update(hubUrl, stored.electionId, (e) => withMailResults(e, results))
      const sent = results.filter((r) => r.status === 'sent').length
      toaster.create({
        type: sent === results.length ? 'success' : 'warning',
        title: `${sent} of ${results.length} ${results.length === 1 ? 'invitation' : 'invitations'} sent`,
      })
    } catch (err) {
      setError(err instanceof Error && err.name === 'HubNetworkError' ? GATE_DOWN : actionErrorText(err))
    } finally {
      setBusy(undefined)
    }
  }

  // One at a time: each cast runs a signing SDK of its own, and the hub batches what arrives.
  const fillRandom = async () => {
    if (!anchor || !doc) return
    setError(undefined)
    try {
      for (const [i, voter] of stored.voters.entries()) {
        setBusy(`Voting ${i + 1} of ${stored.voters.length}`)
        await castAnswers({
          hubUrl,
          anchor,
          electionId: stored.electionId,
          paramsHex: stored.paramsHex,
          doc,
          answers: randomAnswers(doc.metadata.questions),
          seed: voter.seed,
        })
      }
      toaster.create({ type: 'success', title: 'A random ballot was cast for every voter' })
    } catch (err) {
      setError(actionErrorText(err))
    } finally {
      setBusy(undefined)
      void queryClient.invalidateQueries({ queryKey: [hubUrl, 'election', stored.electionId] })
    }
  }

  const title = stored.access === 'links' ? 'Voter links' : stored.access === 'email' ? 'Invitations' : 'Open link'
  const subtitle =
    stored.access === 'links'
      ? 'One private link per voter. Send each to one person: whoever holds a link can vote with it. Links are shortened on screen; the copy buttons give you all of each.'
      : stored.access === 'email'
        ? 'Each voter gets a private link by e-mail.'
        : 'One link for everyone. Share it wherever your voters are.'

  if (share === 'description') {
    return (
      <PageSection title={title} subtitle={subtitle} data-testid='share-panel' data-share={share}>
        <Text fontSize='sm' color='fg.muted'>
          {stored.access === 'email' ? 'Invitations can be sent' : 'The link appears here'} once the description is stored: voters
          who arrived before would find a vote without questions.
        </Text>
      </PageSection>
    )
  }

  return (
    <PageSection title={title} subtitle={subtitle} data-testid='share-panel' data-share={share}>
      <Stack gap={4}>
        {share === 'preparing' && (
          <Notice status='info'>
            Voting has not opened yet: the vote is <Plain id='setup'>getting ready</Plain>, which takes under a minute.
            {stored.access === 'email' ? ' Invitations can be sent as soon as it opens.' : ' You can already share the link.'}
          </Notice>
        )}
        {share === 'closed' && <Notice status='neutral'>Voting is over. These links no longer take ballots; they show the result.</Notice>}

        {stored.access === 'open' && (
          <Flex gap={2} align='center'>
            <Box flex='1' minW={0}>
              <CopyField label='The open link' value={linkOf()} testId='open-link' />
            </Box>
            <Button asChild size='sm' variant='outline'>
              <a href={linkOf()} target='_blank' rel='noreferrer'>
                Open <LuExternalLink />
              </a>
            </Button>
          </Flex>
        )}

        {stored.access === 'email' && (
          <>
            {mailRefusal && open && <Notice status='warning'>{mailRefusal}</Notice>}
            <Flex gap={2} wrap='wrap' align='center'>
              <Button
                size='sm'
                onClick={() => void invite()}
                disabled={!open || !anchor || Boolean(busy) || toInvite.length === 0 || Boolean(mailRefusal)}
                loading={Boolean(busy)}
                loadingText={busy}
                data-testid='send-invitations'
              >
                <LuSend />{' '}
                {toInvite.length === 0
                  ? 'All invitations sent'
                  : failed > 0 && failed === toInvite.length
                    ? `Send again to the ${failed} that failed`
                    : `Send ${toInvite.length} ${toInvite.length === 1 ? 'invitation' : 'invitations'}`}
              </Button>
            </Flex>
          </>
        )}

        {stored.access === 'links' && (
          <Flex gap={2} wrap='wrap'>
            <Button size='sm' variant='outline' onClick={() => void copy(stored.voters.map((v) => linkOf(v.seed)).join('\n'), 'All links')} data-testid='copy-all'>
              <LuCopy /> Copy all links
            </Button>
            <Button size='sm' variant='outline' onClick={() => download(`voter-links-${stored.electionId.slice(0, 8)}.csv`, linksCsv(stored, origin, query))} data-testid='download-csv'>
              <LuDownload /> Download as CSV
            </Button>
          </Flex>
        )}

        {stored.access !== 'open' && (
          <Box as='ol' listStyleType='none' m={0} p={0} display='grid' gridTemplateColumns='minmax(0, 1fr)' gap={2} className='ph-no-capture' data-testid='voter-list'>
            {stored.voters.map((v, i) => {
              const mail = MAIL[v.mail ?? 'none']
              return (
                <Flex as='li' key={v.voterId} gap={2} align='center' wrap={{ base: 'wrap', md: 'nowrap' }} data-testid='voter-row' data-mail={v.mail ?? 'none'}>
                  <Flex align='center' gap={2} w={{ base: 'full', md: stored.access === 'email' ? '50%' : '88px' }} flexShrink={0} minW={0}>
                    {stored.access === 'email' ? (
                      <>
                        <Text fontSize='sm' truncate title={v.email}>
                          {v.email}
                        </Text>
                        <Tag.Root size='sm' colorPalette={mail.palette} flexShrink={0} title={v.mailError}>
                          <Tag.Label>{mail.label}</Tag.Label>
                        </Tag.Root>
                      </>
                    ) : (
                      <Text fontSize='sm' whiteSpace='nowrap'>
                        Voter <Text as='span' fontFamily='mono'>{i + 1}</Text>
                      </Text>
                    )}
                  </Flex>
                  <Box flex='1' minW={0}>
                    <CopyField label={`the link of ${v.email ?? `voter ${i + 1}`}`} value={linkOf(v.seed)} secret testId='voter-link' />
                  </Box>
                </Flex>
              )
            })}
          </Box>
        )}

        {stored.access === 'email' && stored.voters.some((v) => v.mail === 'limit') && (
          <Text fontSize='xs' color='fg.muted'>
            “Limit reached”: the invitation service sends each address at most two mails per vote, and caps the mails of a day.
            Copy the link and send it yourself.
          </Text>
        )}

        {error && (
          <Notice status='error' title='That did not work'>
            {error}
          </Notice>
        )}

        {stored.access === 'links' && (
          <Flex gap={3} align='center' wrap='wrap' pt={3} borderTop='1px solid' borderColor='border.muted'>
            <Button size='xs' variant='ghost' onClick={() => void fillRandom()} disabled={!open || !anchor || !doc || Boolean(busy)} loading={Boolean(busy)} loadingText={busy} data-testid='fill-random'>
              <LuDices /> Fill with random votes
            </Button>
            <Text fontSize='xs' color='fg.muted'>
              For demos: this browser casts a random ballot for every voter.
            </Text>
          </Flex>
        )}
      </Stack>
    </PageSection>
  )
}
