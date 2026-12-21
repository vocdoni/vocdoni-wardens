import { Box, Button, Skeleton, Text } from '@chakra-ui/react'
import { BALLOT_PROOFS_NOT_CHECKED } from '@vocdoni/wardens-sdk'
import { Notice, warningText } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import { LuExternalLink } from 'react-icons/lu'
import type { ResultCheck as Check } from '~api/useResultCheck'
import { Detail, Plain } from '~components/help/Plain'
import { CHECKED, PROOFS_CHECKED, PROOFS_NOT_CHECKED, SELF_CHECKED, type Coverage } from '~lib/check'

const Explorer = ({ href, children }: { href: string; children: string }) => (
  <Button asChild size='xs' variant='outline' flexShrink={0}>
    <a href={href} target='_blank' rel='noreferrer'>
      {children} <LuExternalLink />
    </a>
  </Button>
)

const Again = ({ onClick }: { onClick: () => void }) => (
  <Button size='xs' variant='outline' onClick={onClick} flexShrink={0} data-testid='check-again'>
    Check again
  </Button>
)

type Offer = Extract<Check, { status: 'done' }>['proofs']

/** The verifier's warnings in plain words, with its own terms one click away for whoever audits. */
const Warnings = ({ warnings, proofs }: Pick<Coverage, 'proofs' | 'warnings'>) => {
  // "Not checked" is already the bold line above; its term stays in the exact detail.
  const plain = warnings.filter((w) => proofs || !w.startsWith(BALLOT_PROOFS_NOT_CHECKED)).map((w) => warningText(w, 'voting service').plain)
  return (
    <Box fontSize='xs' mt={1} data-testid='check-warnings'>
      {plain.map((sentence) => (
        <Text key={sentence} data-testid='check-warning'>
          {sentence}
        </Text>
      ))}
      <Detail summary='The check’s own words' testId='check-warning-terms'>
        {warnings.join('; ')}
      </Detail>
    </Box>
  )
}

/** What the check said of the ballot proofs: checked, or plainly not, with the verifier's own warnings. */
const Proofs = ({ proofs, warnings, offer }: Pick<Coverage, 'proofs' | 'warnings'> & { offer?: Offer }) => (
  <Box mt={1.5} data-testid='proofs-line' data-proofs={proofs ? 'checked' : 'not-checked'}>
    {proofs ? (
      <>
        <Plain id='proof'>Ballot proofs</Plain> checked. {PROOFS_CHECKED}
      </>
    ) : (
      <Box as='span' fontWeight='bold'>
        {PROOFS_NOT_CHECKED}
      </Box>
    )}
    {warnings.length > 0 && <Warnings warnings={warnings} proofs={proofs} />}
    {offer && (
      <Box mt={2}>
        <Button size='xs' variant='outline' onClick={offer.run} data-testid='run-proofs'>
          Check the ballot proofs too ({offer.size} more)
        </Button>
      </Box>
    )}
  </Box>
)

/** Whether the totals were checked, in one line an organizer can read, above the numbers. */
export const ResultCheck = ({ check, explorerHref }: { check: Check; explorerHref: string }) => {
  const box = (node: ReactNode, outcome: string) => (
    <div data-testid='result-check' data-check={outcome}>
      {node}
    </div>
  )
  if (check.status === 'waiting') return box(<Skeleton height='56px' aria-label='Preparing to check the results' />, 'waiting')
  if (check.status === 'running') {
    return box(
      <Notice status='info' title='Checking the results…'>
        This page is downloading the public record of the vote, checking it and adding it up again by itself. It takes a few
        seconds.
      </Notice>,
      'running'
    )
  }
  if (check.status === 'ask') {
    return box(
      <Notice
        status='neutral'
        title='These results are not checked yet'
        action={
          <Button size='sm' onClick={check.run} flexShrink={0} data-testid='run-check'>
            Check the results
          </Button>
        }
      >
        The numbers below are the ones the <Plain id='service'>voting service</Plain> published. This page can add up the public
        record again by itself, which means {check.size} to download.
      </Notice>,
      'ask'
    )
  }
  if (check.status === 'too-large') {
    return box(
      <Notice status='neutral' title='These results are not checked here' action={<Explorer href={explorerHref}>How to check it</Explorer>}>
        The numbers below are the ones the <Plain id='service'>voting service</Plain> published. This vote has too many ballots to
        check inside a web page; the explorer explains how to check it with a program.
      </Notice>,
      'too-large'
    )
  }
  if (check.status === 'error') {
    return box(
      <Notice status='warning' title='The results could not be checked' action={<Again onClick={check.retry} />}>
        The numbers below are the ones the <Plain id='service'>voting service</Plain> published; this page could not check them.
        <Text mt={1} overflowWrap='anywhere'>
          {check.message}
        </Text>
      </Notice>,
      'error'
    )
  }

  const { outcome } = check
  if (outcome.kind === 'checked') {
    return box(
      <Notice status={outcome.proofs ? 'success' : 'neutral'} title={CHECKED}>
        This page downloaded the public record of the vote and added it up again, without relying on what the{' '}
        <Plain id='service'>voting service</Plain> says. The numbers match. Only each voter’s last ballot is counted.
        <Proofs proofs={outcome.proofs} warnings={outcome.warnings} offer={check.proofs} />
        <Detail summary='What was checked'>
          Every counted ballot is in the public log, the log and the count carry the signatures of the{' '}
          <Plain id='wardens'>wardens</Plain> on this site’s <Plain id='trusted-list'>list</Plain>, and the
          published totals are what their pieces of the count add up to. The explorer shows each step.
        </Detail>
      </Notice>,
      'checked'
    )
  }
  if (outcome.kind === 'self') {
    return box(
      <Notice status='neutral' title={SELF_CHECKED}>
        This site has no <Plain id='trusted-list'>list of trusted wardens</Plain> to compare with, so the check only shows that
        the voting service’s records agree with themselves. A dishonest service would pass it too.
        <Proofs proofs={outcome.proofs} warnings={outcome.warnings} offer={check.proofs} />
      </Notice>,
      'self'
    )
  }
  if (outcome.kind === 'differs') {
    return box(
      <Notice status='error' title='The voting service published other totals than this page computed' action={<Explorer href={explorerHref}>See the check</Explorer>}>
        The numbers below are the ones this page added up from the public record. Do not rely on the published result until the
        organizer has looked into it.
      </Notice>,
      'differs'
    )
  }
  if (outcome.kind === 'refuted') {
    return box(
      <Notice status='error' title='The check failed: do not rely on these totals' action={<Explorer href={explorerHref}>See the check</Explorer>}>
        The public record of this vote does not hold together, so the numbers below prove nothing.
        {outcome.reason && (
          <Text mt={1} overflowWrap='anywhere'>
            {outcome.reason}
          </Text>
        )}
      </Notice>,
      'refuted'
    )
  }
  return box(
    <Notice status='warning' title='The check could not finish' action={<Again onClick={check.retry} />}>
      The numbers below are the ones the <Plain id='service'>voting service</Plain> published; this page could not confirm them.
      {outcome.reason && (
        <Text mt={1} overflowWrap='anywhere'>
          {outcome.reason}
        </Text>
      )}
    </Notice>,
    'incomplete'
  )
}
