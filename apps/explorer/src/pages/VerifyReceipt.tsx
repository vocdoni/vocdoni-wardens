import { Box, Button, Flex, Grid, Input, Link, Stack, Tabs, Tag, Text, Textarea } from '@chakra-ui/react'
import { ReceiptError, isId, normalizeId, parseReceipt } from '@vocdoni/wardens-sdk'
import { useEffect, useMemo, useRef, useState } from 'react'
import { LuUpload } from 'react-icons/lu'
import { Link as RouterLink, useLocation, useNavigate } from 'react-router'
import { describeError } from '~api/errors'
import { useBallot, useElection, useReportFields, useVerificationPlan } from '~api/hooks'
import { BALLOT_STATUS, fateText } from '~components/election/ballotFate'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { HashDisplay } from '~components/shared/HashDisplay'
import { HubReported, Notice, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { BallotFlags, ModeTag } from '~components/shared/Tags'
import { ReportView } from '~components/verify/ReportView'
import { PlanNote, RunProgress, TrustBlock } from '~components/verify/RunParts'
import { hubHost } from '~config/hubs'
import { useHub } from '~contexts/HubContext'
import type { RunKey } from '~verify/run'
import { verifierRuntime } from '~verify/runtime'
import { useVerification } from '~verify/useVerification'

/** The receipt being checked. `paramsHex` is present only when it came from a receipt file. */
interface Target {
  electionId: string
  pkgDigest: string
  paramsHex?: string
}

/** `#<electionId>/<pkgDigest>`: the fragment is the one part of the address no server is sent. */
export const parseReceiptFragment = (hash: string): Target | undefined => {
  const [electionId, pkgDigest, ...rest] = hash.replace(/^#/, '').split('/')
  if (rest.length > 0 || !electionId || !pkgDigest || !isId(electionId) || !isId(pkgDigest)) return undefined
  return { electionId: normalizeId(electionId), pkgDigest: normalizeId(pkgDigest) }
}

const MAX_RECEIPT_BYTES = 64 * 1024

const VerifyReceiptPage = () => {
  const { hubUrl, sdk, trust } = useHub()
  const { resolved } = trust
  const { hash } = useLocation()
  const navigate = useNavigate()
  const fromHash = useMemo(() => parseReceiptFragment(hash), [hash])

  const [target, setTarget] = useState<Target | undefined>(fromHash)
  const [tab, setTab] = useState(fromHash ? 'ids' : 'file')
  const [draft, setDraft] = useState('')
  const [electionInput, setElectionInput] = useState(fromHash?.electionId ?? '')
  const [digestInput, setDigestInput] = useState(fromHash?.pkgDigest ?? '')
  const [error, setError] = useState<string>()
  const file = useRef<HTMLInputElement>(null)

  // A link opened over this page changes only the fragment: follow it, unless it names the receipt in hand.
  useEffect(() => {
    if (!fromHash) return
    setTarget((t) => (t?.electionId === fromHash.electionId && t.pkgDigest === fromHash.pkgDigest ? t : fromHash))
    setElectionInput(fromHash.electionId)
    setDigestInput(fromHash.pkgDigest)
  }, [fromHash])

  const choose = (next: Target) => {
    setTarget(next)
    setError(undefined)
    setElectionInput(next.electionId)
    setDigestInput(next.pkgDigest)
    navigate({ hash: `#${next.electionId}/${next.pkgDigest}` }, { replace: true })
  }

  // Parsed as strictly as wardens-cli: the params are decoded in WASM, which this loads.
  const loadReceiptText = async (text: string) => {
    try {
      choose(await parseReceipt(text, { runtime: verifierRuntime() }))
    } catch (err) {
      setError(err instanceof ReceiptError ? `${err.message}.` : 'The receipt could not be read.')
    }
  }

  const upload = async (picked: File | undefined) => {
    if (!picked) return
    if (picked.size > MAX_RECEIPT_BYTES) return setError('That file is too large to be a receipt.')
    const text = await picked.text()
    setDraft(text)
    await loadReceiptText(text)
  }

  const lookUp = () => {
    if (!isId(electionInput) || !isId(digestInput)) {
      return setError('Both the election id and the receipt digest are 64 hexadecimal characters.')
    }
    choose({ electionId: normalizeId(electionInput), pkgDigest: normalizeId(digestInput) })
  }

  const election = useElection(target?.electionId)
  const ballot = useBallot(target?.electionId, target?.pkgDigest)
  const plan = useVerificationPlan(target?.electionId ?? '', false, Boolean(target) && election.isSuccess)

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
      // The light check answers for one set of retained params, so they are part of the question.
      // It has no self-consistency form: without a list there is nothing to run.
      light:
        target.paramsHex && resolved.status === 'ready'
          ? { ...base, kind: 'light', receipt: `${target.pkgDigest}/${target.paramsHex}` }
          : undefined,
      // A receipt file pins its params in the full check too, so they are part of its question.
      full: {
        ...base,
        kind: 'full',
        receipt: target.paramsHex ? `${target.pkgDigest}/${target.paramsHex}` : target.pkgDigest,
      },
    }
  }, [target, resolved, hubUrl])

  const current = useMemo(() => [keys.light, keys.full].filter((k): k is RunKey => Boolean(k)), [keys])
  const { state, start, cancel } = useVerification(current)
  const fields = useReportFields(state.status === 'done' ? state.report : undefined)

  const runLight = () => {
    if (!keys.light || !target?.paramsHex) return
    const receipt = { electionId: target.electionId, pkgDigest: target.pkgDigest, paramsHex: target.paramsHex }
    start(keys.light, async (signal) => {
      await sdk.init()
      return sdk.checkReceipt(receipt, { signal })
    })
  }

  const runFull = () => {
    if (!keys.full || !target) return
    // The whole receipt when the page holds a file (its params pinned); a bare digest otherwise.
    const { electionId, pkgDigest, paramsHex } = target
    const receipt = paramsHex ? { electionId, pkgDigest, paramsHex } : pkgDigest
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
    ? 'The light check needs a trusted-wardens list. Add one above, or run the full check as a ' +
      'self-consistency check.'
    : !target?.paramsHex
      ? 'The light check needs your receipt file: it holds the election parameters you saw when you voted.'
      : verified === false
        ? 'This is a stock election. The light check exists only for verified elections; use the full check.'
        : undefined
  const status = ballot.data ? (BALLOT_STATUS[ballot.data.status] ?? BALLOT_STATUS.unknown) : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title='Check a receipt'
        subtitle='See whether your ballot was counted. A receipt identifies your ballot package; it does not reveal how you voted.'
      />

      <Notice status='info' title='Who learns what'>
        The hub at {hubHost(hubUrl)} sees which receipt is checked, and from which network address. The site serving
        this explorer does not: the ids stay in the part of the address after “#”, which browsers never send.
      </Notice>

      <PageSection title='Your receipt'>
        <Tabs.Root value={tab} onValueChange={(e) => setTab(e.value)}>
          <Tabs.List mb={4}>
            <Tabs.Trigger value='file'>Receipt file</Tabs.Trigger>
            <Tabs.Trigger value='ids'>Election id and digest</Tabs.Trigger>
          </Tabs.List>
          <Tabs.Content value='file' p={0}>
            <Stack gap={3}>
              <Text fontSize='sm' color='fg.muted'>
                The receipt your voting application saved. It is read in this browser and not uploaded anywhere.
              </Text>
              <Textarea
                aria-label='Receipt file contents'
                placeholder='{"electionId": "…", "pkgDigest": "…", "paramsHex": "…"}'
                fontFamily='mono'
                fontSize='xs'
                rows={5}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
              />
              <Flex gap={2} wrap='wrap'>
                <Button size='sm' onClick={() => void loadReceiptText(draft)} disabled={!draft.trim()}>
                  Use this receipt
                </Button>
                <Button size='sm' variant='outline' onClick={() => file.current?.click()}>
                  <LuUpload /> Upload receipt file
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
            </Stack>
          </Tabs.Content>
          <Tabs.Content value='ids' p={0}>
            <Stack gap={3}>
              <Text fontSize='sm' color='fg.muted'>
                Without the file you can still see what the hub reports and run the full check.
              </Text>
              <Input
                aria-label='Election id'
                placeholder='Election id'
                fontFamily='mono'
                value={electionInput}
                onChange={(e) => setElectionInput(e.target.value)}
              />
              <Input
                aria-label='Receipt digest'
                placeholder='Receipt digest (package digest)'
                fontFamily='mono'
                value={digestInput}
                onChange={(e) => setDigestInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') lookUp()
                }}
              />
              <Button size='sm' alignSelf='flex-start' onClick={lookUp} disabled={!electionInput.trim() || !digestInput.trim()}>
                Look up
              </Button>
            </Stack>
          </Tabs.Content>
        </Tabs.Root>
        {error && (
          <Text mt={3} fontSize='sm' color='red.fg' role='alert'>
            {error}
          </Text>
        )}
      </PageSection>

      {target && (
        <>
          <PageSection title='What the hub reports' subtitle='The hub’s own account of this receipt. Not a check.' right={<HubReported />}>
            {election.isError || ballot.isError ? (
              describeError(election.error ?? ballot.error, hubUrl).notFound ? (
                <Notice status='warning' title='This hub does not know the election'>
                  The receipt may belong to another hub. Switch hub in the header and try again.
                </Notice>
              ) : (
                <QueryError error={election.error ?? ballot.error} onRetry={() => (void election.refetch(), void ballot.refetch())} />
              )
            ) : !ballot.data || !status ? (
              <Text color='fg.muted' aria-busy='true'>
                Asking the hub…
              </Text>
            ) : (
              <Stack gap={3} data-testid='hub-receipt-status' data-status={ballot.data.status}>
                <Flex gap={2} wrap='wrap' align='center'>
                  <Tag.Root colorPalette={status.palette}>
                    <Tag.Label>{status.label}</Tag.Label>
                  </Tag.Root>
                  {ballot.data.status === 'logged' && (
                    <BallotFlags superseded={ballot.data.superseded} excluded={ballot.data.excluded} counted={ballot.data.counted} />
                  )}
                  {election.data && <ModeTag verified={election.data.verified} />}
                </Flex>
                <Text>{fateText(ballot.data)}</Text>
                <DetailGrid columns={{ base: 1, md: 2 }} gap={4}>
                  <DetailRow label='Election'>
                    <HashDisplay value={target.electionId} to={`/elections/${target.electionId}`} copyLabel='Election id' left={12} right={8} />
                  </DetailRow>
                  <DetailRow label='Receipt digest'>
                    <HashDisplay
                      value={target.pkgDigest}
                      to={`/elections/${target.electionId}/ballots/${target.pkgDigest}`}
                      copyLabel='Receipt digest'
                      left={12}
                      right={8}
                    />
                  </DetailRow>
                </DetailGrid>
              </Stack>
            )}
          </PageSection>

          <PageSection title='Check it yourself' subtitle='Run the protocol’s verifier in this browser, against the wardens you trust.'>
            <Stack gap={4}>
              <TrustBlock />

              {selfCheck && (
                <Notice status='warning' title='No trusted-wardens list for this hub'>
                  Without one, a check only compares the hub with its own warden list. Add a list above to verify.
                </Notice>
              )}

              {running ? (
                <RunProgress progress={state.progress} onCancel={cancel} />
              ) : (
                <Grid gap={4} templateColumns={{ base: 'minmax(0, 1fr)', lg: 'minmax(0, 1fr) minmax(0, 1fr)' }}>
                  <Box border='1px solid' borderColor='border' borderRadius='md' p={4}>
                    <Text fontWeight='bold'>Light check</Text>
                    <Text fontSize='sm' color='fg.muted' mt={1} mb={3}>
                      Fast. Uses the counted set the wardens signed and the parameters in your receipt. It relies on
                      fewer than r dishonest wardens and cannot tell why a receipt is not counted.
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
                  <Box border='1px solid' borderColor='border' borderRadius='md' p={4}>
                    <Text fontWeight='bold'>Full check</Text>
                    <Text fontSize='sm' color='fg.muted' mt={1} mb={3}>
                      Verifies the whole election, then says what became of this ballot and why. Works for stock and
                      verified elections.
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
                  <ReportView report={state.report} fields={fields} />
                </Box>
              )}
            </Stack>
          </PageSection>
        </>
      )}

      {!target && (
        <Text fontSize='sm' color='fg.muted'>
          No receipt?{' '}
          <Link asChild variant='plain'>
            <RouterLink to='/elections'>Browse the elections</RouterLink>
          </Link>{' '}
          and verify one as a whole.
        </Text>
      )}
    </Grid>
  )
}

export default VerifyReceiptPage
