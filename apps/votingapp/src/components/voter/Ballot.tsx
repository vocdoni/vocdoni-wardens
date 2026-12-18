import { Box, Button, Heading, Stack, Text } from '@chakra-ui/react'
import { useQueryClient } from '@tanstack/react-query'
import type { ElectionDetail, MetadataDocument } from '@vocdoni/wardens-sdk'
import { Notice, useHub } from '@vocdoni/wardens-ui'
import { useEffect, useState } from 'react'
import { LuCheck, LuSend } from 'react-icons/lu'
import { actionErrorText } from '~api/actionErrors'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { hubQuery } from '~config/hubParam'
import { Plain } from '~components/help/Plain'
import { answerLabels, ballotProblem, emptyAnswers, rememberedAnswers, type Answer } from '~lib/answers'
import { localTime } from '~lib/format'
import { defaultHub } from '~sdk/defaultHub'
import type { Anchor } from '~sdk/signers'
import { castAnswers, openVoterKey, phasesFor, refusalText, RESUME_WAIT_MS, waitStored, type VotePhase } from '~sdk/vote'
import { voteLink } from '~store/elections'
import { forgetChoices, loadLastVote, loadOpenKey, saveLastVote, saveOpenKey, type LastVote } from '~store/voter'
import { CodeCard } from './CodeCard'
import { CopyField } from './CopyField'
import { PhaseList } from './PhaseList'
import { QuestionCard } from './QuestionCard'
import { ActionBar } from './VoterShell'

/** Who is voting: the key of a personal link, or this browser's own key behind the gate. */
export type VoterKey = { mode: 'link'; seed: string; voterId: string } | { mode: 'open'; gateUrl: string; voterId?: string }

interface Props {
  election: ElectionDetail
  doc: MetadataDocument
  anchor: Anchor
  voter: VoterKey
}

const storage = () => {
  try {
    return window.localStorage
  } catch {
    return undefined
  }
}

const SuccessDisc = () => (
  <Box
    aria-hidden
    display='flex'
    alignItems='center'
    justifyContent='center'
    boxSize={{ base: 12, lg: 14 }}
    borderRadius='full'
    bg='viz.good'
    color='white'
    fontSize='28px'
    flexShrink={0}
  >
    <LuCheck strokeWidth={2.5} />
  </Box>
)

/** The ballot of an open vote: questions as cards, one Vote action, the sending steps, then the code. */
export const Ballot = ({ election, doc, anchor, voter }: Props) => {
  const { hubUrl } = useHub()
  const queryClient = useQueryClient()
  const { electionId } = election
  const questions = doc.metadata.questions
  const open = voter.mode === 'open'
  const [last, setLast] = useState<LastVote | undefined>(() =>
    voter.voterId ? loadLastVote(storage(), hubUrl, electionId, voter.voterId) : undefined
  )
  const [answers, setAnswers] = useState<Answer[]>(() => emptyAnswers(questions))
  // A returning voter sees what they hold first, and opens the ballot to change it.
  const [stage, setStage] = useState<'edit' | 'sending' | 'done'>(() => (last ? 'done' : 'edit'))
  const [phase, setPhase] = useState<VotePhase>('sealing')
  const [phases, setPhases] = useState<VotePhase[]>(() => phasesFor(false))
  const [prefilled, setPrefilled] = useState(false)
  const [error, setError] = useState<string>()
  const [sent, setSent] = useState<Answer[]>()
  const [forgotten, setForgotten] = useState(false)

  // A queued ballot is followed until the wardens store it or the hub refuses it, also after a reload.
  const waiting = last?.state === 'queued' ? last.pkgDigest : undefined
  const linkSeed = voter.mode === 'link' ? voter.seed : undefined
  const linkId = voter.mode === 'link' ? voter.voterId : undefined
  useEffect(() => {
    const openKey = linkSeed ? undefined : loadOpenKey(storage(), hubUrl, electionId)
    const seed = linkSeed ?? openKey?.seed
    const id = linkId ?? openKey?.voterId
    if (!waiting || !seed || !id) return
    let live = true
    const follow = async () => {
      for (;;) {
        try {
          const end = await waitStored({ hubUrl, anchor, electionId, pkgDigest: waiting, seed })
          const now = loadLastVote(storage(), hubUrl, electionId, id)
          if (!live || now?.pkgDigest !== waiting) return
          const vote: LastVote = { ...now, state: end.state, ...(end.state === 'refused' ? { reason: end.reason } : {}) }
          saveLastVote(storage(), hubUrl, electionId, id, vote)
          setLast(vote)
          return
        } catch {
          // A queue that stalled or a hub that is away: the wait resumes while the page is open.
          await new Promise((resolve) => setTimeout(resolve, RESUME_WAIT_MS))
          if (!live) return
        }
      }
    }
    void follow()
    return () => {
      live = false
    }
  }, [waiting, linkSeed, linkId, hubUrl, anchor, electionId])

  const problem = ballotProblem(questions, answers)
  const query = hubQuery(hubUrl, defaultHub())
  const explorer = explorerLinks(readExplorerUrl(), query)
  const until = localTime(election.end)

  const vote = async () => {
    if (problem) return
    setError(undefined)
    // A browser that already holds its pass skips the robot check, so the list does not promise one.
    const needsPass = open && !loadOpenKey(storage(), hubUrl, electionId)?.credential
    setPhases(phasesFor(needsPass))
    setPhase(needsPass ? 'robot' : 'sealing')
    setStage('sending')
    try {
      let seed: string
      let id: string
      let credential: string | undefined
      if (voter.mode === 'open') {
        const stored = loadOpenKey(storage(), hubUrl, electionId)
        const key = await openVoterKey({ gateUrl: voter.gateUrl, electionId, stored, onPhase: setPhase })
        saveOpenKey(storage(), hubUrl, electionId, key)
        ;({ seed, voterId: id, credential } = key)
      } else {
        ;({ seed, voterId: id } = voter)
      }
      let sent: { code: string; pkgDigest: string }
      try {
        sent = await castAnswers({ hubUrl, anchor, electionId, paramsHex: election.paramsHex, doc, answers, seed, credential, onPhase: setPhase })
      } catch (err) {
        // A pass the hub refused is dropped, so the next try asks the gate for a new one.
        const stored = open ? loadOpenKey(storage(), hubUrl, electionId) : undefined
        if (stored) saveOpenKey(storage(), hubUrl, electionId, { ...stored, credential: undefined })
        throw err
      }
      // The choices stay in this browser's storage only: they show and pre-fill a later change of vote.
      const vote: LastVote = {
        code: sent.code,
        at: Date.now(),
        answers,
        ...(last ? { replaced: true } : {}),
        pkgDigest: sent.pkgDigest,
        state: 'queued',
      }
      saveLastVote(storage(), hubUrl, electionId, id, vote)
      setLast(vote)
      setSent(answers)
      setForgotten(false)
      setStage('done')
      window.scrollTo({ top: 0 })
      void queryClient.invalidateQueries({ queryKey: [hubUrl, 'election', electionId] })
    } catch (err) {
      setError(actionErrorText(err))
      setStage('edit')
    }
  }

  if (stage === 'sending') {
    return (
      <Box role='status' aria-live='polite' data-testid='sending'>
        <Heading as='h2' size='xl' mb={1}>
          Sending your vote
        </Heading>
        <Text color='fg.muted' mb={4}>
          Keep this page open. It takes a few seconds.
        </Text>
        <PhaseList phases={phases} current={phase} />
      </Box>
    )
  }

  if (stage === 'done' && last) {
    const openKey = open ? loadOpenKey(storage(), hubUrl, electionId) : undefined
    const kept = rememberedAnswers(questions, last.answers)
    const shown = sent ?? kept
    return (
      <Stack gap={6} data-testid='voted'>
        <Stack direction='row' gap={4} align='center'>
          <SuccessDisc />
          <Box>
            <Heading as='h2' size='xl'>
              {sent ? 'Your vote was sent' : 'You have voted'}
            </Heading>
            <Text color='fg.muted'>
              {sent ? (
                <>
                  The <Plain id='wardens'>wardens</Plain> confirmed they stored your sealed ballot.
                </>
              ) : (
                `Sent from this browser on ${localTime(last.at)}.`
              )}
            </Text>
          </Box>
        </Stack>

        {shown && (
          <Box className='ph-no-capture' border='1px solid' borderColor='border' borderRadius='lg' p={4} data-testid='sent-summary'>
            <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={2}>
              {sent ? 'What you sent' : 'Your vote now'}
            </Text>
            <Stack gap={3}>
              {questions.map((q, i) => (
                <Box key={i}>
                  <Text fontSize='sm' color='fg.muted' overflowWrap='anywhere'>
                    {q.title}
                  </Text>
                  <Text fontWeight='bold' overflowWrap='anywhere'>
                    {q.type === 'ranked'
                      ? answerLabels(q, shown[i] ?? []).map((label, n) => `${n + 1}. ${label}`).join(', ')
                      : answerLabels(q, shown[i] ?? []).join(', ')}
                  </Text>
                </Box>
              ))}
            </Stack>
            <Text fontSize='xs' color='fg.muted' mt={3}>
              Remembered on this device only, so you can see it or change it later. Your ballot itself travelled sealed. On a
              shared device, you can remove your choices from it; your verification code stays.
            </Text>
            <Button
              size='sm'
              variant='outline'
              mt={3}
              onClick={() => {
                // An open vote's id is made with its first ballot, after this page got its voter.
                const id = voter.voterId ?? openKey?.voterId
                if (id) forgetChoices(storage(), hubUrl, electionId, id)
                setLast({ code: last.code, at: last.at, ...(last.replaced ? { replaced: true } : {}) })
                setSent(undefined)
                setForgotten(true)
              }}
              data-testid='forget-choices'
            >
              Forget my choices on this device
            </Button>
          </Box>
        )}
        {forgotten && !shown && (
          <Text role='status' fontSize='sm' color='fg.muted' data-testid='choices-forgotten'>
            Your choices were removed from this device. Your vote still counts, and your verification code is below.
          </Text>
        )}

        <CodeCard
          code={last.code}
          href={explorer.verify(last.code)}
          replaced={last.replaced}
          state={last.state}
          refusal={last.reason ? refusalText(last.reason) : undefined}
        />

        <Box>
          <Text data-testid='revote-note'>
            You can change your vote until {until} {open ? 'from this browser' : 'with this same link'}. Only your last vote{' '}
            <Plain id='counts'>counts</Plain>.
          </Text>
          {!open && (
            <Text fontSize='sm' color='fg.muted' mt={2} data-testid='keep-link-note'>
              Keep the e-mail or message your link came in: the address of this page no longer holds it.
            </Text>
          )}
          {openKey && (
            <Box mt={4}>
              <Text fontSize='sm' color='fg.muted' mb={2}>
                To change it from another device, keep this private link. Anyone who has it can replace your vote, so do not share
                it. It is shortened on screen; the button copies all of it.
              </Text>
              <CopyField
                label='Your private link'
                value={voteLink(window.location.origin, electionId, query, openKey.seed)}
                secret
                testId='private-link'
              />
            </Box>
          )}
        </Box>

        <Box>
          <Button
            variant='outline'
            onClick={() => {
              setSent(undefined)
              setAnswers(kept ?? emptyAnswers(questions))
              setPrefilled(Boolean(kept))
              setStage('edit')
            }}
            data-testid='change-vote'
          >
            Change my vote
          </Button>
        </Box>
      </Stack>
    )
  }

  return (
    <Box className='ph-no-capture' data-testid='ballot'>
      {last && (
        <Box mb={6}>
          <Notice status='info' title='You are changing your vote'>
            <span data-testid='change-note'>
              {prefilled ? 'Your last vote is filled in; change what you want and vote again.' : 'Answer the questions again.'}
            </span>{' '}
            The vote you send now replaces the one you sent before.
          </Notice>
        </Box>
      )}
      <Stack gap={10}>
        {questions.map((q, i) => (
          <QuestionCard
            key={i}
            index={i}
            total={questions.length}
            question={q}
            answer={answers[i] ?? []}
            onChange={(answer) => setAnswers((all) => all.map((a, n) => (n === i ? answer : a)))}
          />
        ))}
      </Stack>

      {error && (
        <Box mt={6}>
          <Notice status='error' title='Your vote was not sent'>
            {error}
          </Notice>
        </Box>
      )}

      <ActionBar
        note={
          problem
            ? questions.length > 1
              ? `Answer every question to vote. ${problem}`
              : problem
            : last
              ? 'This replaces your earlier vote.'
              : `You can change your vote until ${until}.`
        }
      >
        <Button size='lg' onClick={() => void vote()} disabled={Boolean(problem)} data-testid='vote-button' w={{ base: 'full', md: 'auto' }} minW={{ md: '200px' }}>
          <LuSend /> {last ? 'Send my new vote' : 'Vote'}
        </Button>
        {last && (
          <Button size='lg' variant='ghost' onClick={() => setStage('done')} w={{ base: 'full', md: 'auto' }}>
            Cancel and keep the vote I sent
          </Button>
        )}
      </ActionBar>
    </Box>
  )
}
