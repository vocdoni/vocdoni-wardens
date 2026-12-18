import { Box, Button, Flex, Grid, Link, Stack, Text, Textarea } from '@chakra-ui/react'
import { ReceiptError, decodeReceiptCode, isId, isReceiptCode, normalizeId, parseReceipt } from '@vocdoni/wardens-sdk'
import { describeError, ModeTag, Notice, PageHeader, PageSection, QueryError, Term, hubHost, useHub } from '@vocdoni/wardens-ui'
import { useEffect, useMemo, useRef, useState } from 'react'
import { LuArrowRight, LuUpload } from 'react-icons/lu'
import { Link as RouterLink, useLocation, useNavigate } from 'react-router'
import { useBallot, useElection, useMetadata, useVerificationPlan } from '~api/hooks'
import { HubParamNotice } from '~components/shared/HubParamNotice'
import { ReportView } from '~components/verify/ReportView'
import { PlanNote, RunProgress, TrustBlock } from '~components/verify/RunParts'
import { VoteJourney } from '~components/verify/VoteJourney'
import { ElectionTell } from '~components/election/ElectionTell'
import { HubSays } from '~components/shared/HubSays'
import { TechnicalDetails } from '~components/shared/TechnicalDetails'
import { electionName } from '~election/present'
import { useHubParam } from '~hooks/useHubParam'
import { journeySteps } from '~verify/journey'
import type { RunKey } from '~verify/run'
import { verifierRuntime } from '~verify/runtime'
import { useVerification } from '~verify/useVerification'

/** The ballot being checked. A code or a receipt file also pins the settings the voter saw. */
interface Target {
  electionId: string
  pkgDigest: string
  code?: string
  paramsHex?: string
}

/** `#<electionId>/<pkgDigest>`, the link form older receipts used. */
export const parseReceiptFragment = (hash: string): Target | undefined => {
  const [electionId, pkgDigest, ...rest] = hash.replace(/^#/, '').split('/')
  if (rest.length > 0 || !electionId || !pkgDigest || !isId(electionId) || !isId(pkgDigest)) return undefined
  return { electionId: normalizeId(electionId), pkgDigest: normalizeId(pkgDigest) }
}

/**
 * Reads what a voter pasted: a 130-character code, the two ids of an old link, or a receipt file.
 * Codes and files are decoded in WASM, as strictly as the command-line tool does.
 */
export const readTarget = async (input: string): Promise<Target> => {
  const text = input.trim().replace(/^#/, '')
  // Widened first: the guard would otherwise narrow the text away for the other forms.
  if (isReceiptCode(text as unknown)) {
    const { electionId, pkgDigest } = await decodeReceiptCode(text, { runtime: verifierRuntime() })
    return { electionId, pkgDigest, code: text }
  }
  const ids = parseReceiptFragment(text)
  if (ids) return ids
  if (text.startsWith('{')) return parseReceipt(text, { runtime: verifierRuntime() })
  throw new ReceiptError('this is not a verification code')
}

const MAX_RECEIPT_BYTES = 64 * 1024
const NOT_A_CODE =
  'That is not a verification code. A code is 130 characters long: letters, digits, “-” and “_”. Copy it again from where you saved it.'

const sameTarget = (a: Target | undefined, b: Target) => a?.electionId === b.electionId && a.pkgDigest === b.pkgDigest

const VerifyReceiptPage = () => {
  const { app, hubUrl, sdk, trust } = useHub()
  const { resolved } = trust
  const hubParam = useHubParam()
  const { hash } = useLocation()
  const navigate = useNavigate()
  const [target, setTarget] = useState<Target>()
  const [draft, setDraft] = useState('')
  const [error, setError] = useState<string>()
  const file = useRef<HTMLInputElement>(null)

  const use = async (input: string, fromLink = false) => {
    try {
      const next = await readTarget(input)
      setError(undefined)
      // The address holds less than a receipt file does: it must not replace the file it came from.
      setTarget((t) => (fromLink && sameTarget(t, next) && (!next.code || next.code === t?.code) ? t : next))
      // The fragment is the one part of the address no server is sent.
      if (!fromLink) navigate({ hash: `#${next.code ?? `${next.electionId}/${next.pkgDigest}`}` }, { replace: true })
    } catch (err) {
      setError(err instanceof ReceiptError && input.trim().startsWith('{') ? `${err.message}.` : NOT_A_CODE)
    }
  }
  // A link opened over this page changes only the fragment: follow it, unless it names the ballot in hand.
  const follow = useRef(use)
  follow.current = use
  useEffect(() => {
    const fragment = hash.replace(/^#/, '')
    if (!fragment) return
    setDraft((d) => d || fragment)
    void follow.current(fragment, true)
  }, [hash])

  const upload = async (picked: File | undefined) => {
    if (!picked) return
    if (picked.size > MAX_RECEIPT_BYTES) return setError('That file is too large to be a receipt.')
    const text = await picked.text()
    setDraft(text)
    await use(text)
  }

  const ready = Boolean(target) && !hubParam.switching
  const election = useElection(ready ? target?.electionId : undefined)
  const ballot = useBallot(ready ? target?.electionId : undefined, target?.pkgDigest)
  const metadata = useMetadata(election.data?.electionId)
  const plan = useVerificationPlan(target?.electionId ?? '', false, ready && election.isSuccess)
  // What a check is given: the code, the whole receipt, or the bare digest of an old link.
  const pinned = target?.code ?? (target?.paramsHex ? `${target.pkgDigest}/${target.paramsHex}` : undefined)

  const keys = useMemo((): { light?: RunKey; full?: RunKey } => {
    if (!target) return {}
    const anchor =
      resolved.status === 'ready'
        ? { trustSource: resolved.source, trustListSha256: resolved.sha256 }
        : resolved.status === 'none'
          ? { trustSource: 'hub' as const, trustListSha256: null }
          : undefined
    if (!anchor) return {}
    const base = { hubUrl, electionId: target.electionId, checkBallotProofs: false, ...anchor }
    return {
      // The light check answers for one set of retained settings, so they are part of the question.
      // It has no self-consistency form: without a list there is nothing to run.
      light: pinned && resolved.status === 'ready' ? { ...base, kind: 'light', receipt: pinned } : undefined,
      full: { ...base, kind: 'full', receipt: pinned ?? target.pkgDigest },
    }
  }, [target, pinned, resolved, hubUrl])
  const current = useMemo(() => [keys.light, keys.full].filter((k): k is RunKey => Boolean(k)), [keys])
  const { state, start, cancel } = useVerification(current)

  const receiptOf = (t: Target) =>
    t.code ?? (t.paramsHex ? { electionId: t.electionId, pkgDigest: t.pkgDigest, paramsHex: t.paramsHex } : undefined)
  const runLight = () => {
    const receipt = target && receiptOf(target)
    if (!keys.light || !receipt) return
    start(keys.light, async (signal) => {
      await sdk.init()
      return sdk.checkReceipt(receipt, { signal })
    })
  }
  const runFull = () => {
    if (!keys.full || !target) return
    const receipt = receiptOf(target) ?? target.pkgDigest
    // The SDK holds the selected list; without one the full check runs against the hub's own list.
    const selfConsistency = keys.full.trustSource === 'hub'
    start(keys.full, async (signal, onProgress) => {
      await sdk.init()
      return sdk.verifyElection(target.electionId, { receipt, onProgress, signal, selfConsistency })
    })
  }

  const verified = election.data?.verified
  const selfCheck = resolved.status === 'none'
  const running = state.status === 'running'
  const lightBlocked = selfCheck
    ? 'The light check needs a trusted wardens list. Add one above, or run the full check as a self-consistency check.'
    : !pinned
      ? 'The light check needs your verification code or receipt file: it holds the election settings you saw when you voted.'
      : undefined
  // A stock election has no light check, so its one check is offered alone.
  const lightOffered = verified !== false
  const title = metadata.status === 'ok' ? metadata.doc.metadata.title : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      {hubParam.refused && <HubParamNotice />}
      <PageHeader
        title='Check your vote'
        subtitle={
          <Text as='span'>
            Paste the <Term id='receipt'>verification code</Term> you got after voting to follow your ballot: sent, logged,
            counted. The code does not show how you voted, and neither does this page: nobody can look that up.
          </Text>
        }
      />
      <PageSection title='Your verification code'>
        <Stack gap={3}>
          <Textarea
            aria-label='Verification code or receipt'
            placeholder='Paste your 130-character code here'
            fontFamily='mono'
            fontSize='sm'
            rows={3}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            data-testid='code-input'
          />
          <Flex gap={2} wrap='wrap'>
            <Button size='sm' onClick={() => void use(draft)} disabled={!draft.trim()}>
              Check this code
            </Button>
            <Button size='sm' variant='outline' onClick={() => file.current?.click()}>
              <LuUpload /> Upload a receipt file
            </Button>
            <input
              ref={file}
              type='file'
              accept='.json,application/json'
              hidden
              aria-label='Receipt file'
              onChange={(e) => {
                void upload(e.target.files?.[0])
                e.target.value = ''
              }}
            />
          </Flex>
          {error && (
            <Text fontSize='sm' color='red.fg' role='alert' data-testid='code-error'>
              {error}
            </Text>
          )}
          <Text fontSize='xs' color='fg.muted'>
            Who learns what: the hub at {hubHost(hubUrl)} sees which ballot is looked up and from which network address.
            The site serving this page does not, because the code stays after the “#” of the address.
          </Text>
          <TechnicalDetails title='For auditors: other forms of a receipt'>
            <Text fontSize='sm' color='fg.muted'>
              Older receipts work too: a receipt file (JSON), or an election id and a ballot digest written as
              &ldquo;id/digest&rdquo;.
            </Text>
          </TechnicalDetails>
        </Stack>
      </PageSection>

      {target && (
        <>
          <PageSection
            title='What happened to your ballot'
            subtitle='What the hub, the server that collects the ballots, says about it. To be sure of it, run a check below.'
            right={<HubSays />}
          >
            {election.isError || ballot.isError ? (
              describeError(election.error ?? ballot.error, hubUrl, app.noun).notFound ? (
                <Notice status='warning' title='This hub does not know the election'>
                  The code may belong to another hub. Switch hub in the header and try again.
                </Notice>
              ) : (
                <QueryError error={election.error ?? ballot.error} onRetry={() => (void election.refetch(), void ballot.refetch())} />
              )
            ) : !ballot.data || !election.data ? (
              <Text color='fg.muted' aria-busy='true'>
                Asking the hub…
              </Text>
            ) : (
              <Stack gap={4} data-testid='hub-receipt-status' data-status={ballot.data.status}>
                <Flex gap={2} wrap='wrap' align='center' fontSize='sm'>
                  <Text color='fg.muted'>Election</Text>
                  <Link asChild variant='plain' fontWeight='bold' data-testid='receipt-election'>
                    <RouterLink to={`/elections/${target.electionId}`}>
                      {electionName(target.electionId, title)} <LuArrowRight />
                    </RouterLink>
                  </Link>
                  <ModeTag verified={election.data.verified} />
                  <Box w='full' data-testid='receipt-election-tell'>
                    <ElectionTell election={election.data} />
                  </Box>
                </Flex>
                <VoteJourney steps={journeySteps(ballot.data, target.electionId, target.pkgDigest, election.data.state)} />
              </Stack>
            )}
          </PageSection>

          <PageSection title='Check it yourself' subtitle='Let your browser confirm it, instead of taking the hub’s word.'>
            <Stack gap={4}>
              <TrustBlock />
              {selfCheck && (
                <Notice status='warning' title='No trusted wardens list for this hub'>
                  Without one, a check only compares the hub with its own warden list. Add a list above to verify.
                </Notice>
              )}
              {running ? (
                <RunProgress progress={state.progress} onCancel={cancel} />
              ) : (
                <Grid
                  gap={4}
                  templateColumns={{ base: 'minmax(0, 1fr)', lg: lightOffered ? 'minmax(0, 1fr) minmax(0, 1fr)' : 'minmax(0, 1fr)' }}
                >
                  {lightOffered && (
                    <Box border='1px solid' borderColor='border' borderRadius='md' p={4} data-testid='light-check'>
                      <Text fontWeight='bold'>
                        Quick answer: is it counted?{' '}
                        <Text as='span' fontSize='xs' fontWeight='normal' color='fg.muted'>
                          (light check)
                        </Text>
                      </Text>
                      <Text fontSize='sm' color='fg.muted' mt={1} mb={3}>
                        Takes a moment. Uses the list of counted ballots the wardens signed (the{' '}
                        <Term id='counted-set'>counted set</Term>) and the settings in your code. It says whether your
                        ballot is counted, not why.
                      </Text>
                      <Button size='sm' onClick={runLight} disabled={Boolean(lightBlocked) || !keys.light}>
                        Run the light check
                      </Button>
                      {lightBlocked && (
                        <Text fontSize='xs' color='fg.muted' mt={2} data-testid='light-blocked'>
                          {lightBlocked}
                        </Text>
                      )}
                    </Box>
                  )}
                  <Box border='1px solid' borderColor='border' borderRadius='md' p={4} data-testid='full-check'>
                    <Text fontWeight='bold'>
                      Recount the whole election{' '}
                      <Text as='span' fontSize='xs' fontWeight='normal' color='fg.muted'>
                        (full check)
                      </Text>
                    </Text>
                    <Text fontSize='sm' color='fg.muted' mt={1} mb={3}>
                      Your browser downloads the public log and adds up every counted ballot again, then says what
                      became of your ballot and why.
                    </Text>
                    <Button
                      size='sm'
                      variant='outline'
                      colorPalette={selfCheck ? 'orange' : undefined}
                      onClick={runFull}
                      disabled={!keys.full || plan.data?.allowed === false}
                    >
                      {selfCheck ? 'Run the full check against the hub’s list' : 'Run the full check'}
                    </Button>
                    {plan.data && (
                      <Box mt={2}>
                        <PlanNote plan={plan.data} />
                      </Box>
                    )}
                  </Box>
                </Grid>
              )}
              {resolved.status === 'error' && (
                <Text fontSize='sm' color='red.fg'>
                  Fix the trusted list above to run a check.
                </Text>
              )}
              {state.status === 'error' && (
                <Notice status='error' title='The check could not start'>
                  {state.message}
                </Notice>
              )}
              {state.status === 'done' && (
                <Box borderTop='1px solid' borderColor='border' pt={4}>
                  <ReportView report={state.report} />
                </Box>
              )}
            </Stack>
          </PageSection>
        </>
      )}
      {!target && (
        <Text fontSize='sm' color='fg.muted'>
          No code?{' '}
          <Link asChild variant='plain'>
            <RouterLink to='/elections'>Browse the elections</RouterLink>
          </Link>{' '}
          and check one as a whole, or read{' '}
          <Link asChild variant='plain'>
            <RouterLink to='/how-it-works'>how it works</RouterLink>
          </Link>
          .
        </Text>
      )}
    </Grid>
  )
}

export default VerifyReceiptPage
