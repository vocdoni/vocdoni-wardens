import { Box, Flex, Stack, Text } from '@chakra-ui/react'
import { bytes, consistencyText, HashDisplay, warningText } from '@vocdoni/wardens-ui'
import { LuCircleAlert, LuCircleCheck, LuTriangleAlert } from 'react-icons/lu'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { TechnicalDetails } from '~components/shared/TechnicalDetails'
import { TEXT } from '~election/present'
import { REPLACED_ADVICE, REPLACED_NEXT, REPLACED_ORGANIZER } from '~verify/journey'
import type { VerificationReport } from '~types/api'
import { presentReport, trustSourceLabel } from '~verify/present'

const AUDIT_TITLE = 'For auditors: details of this check'

const CHECKS: Record<VerificationReport['checkKind'], string> = {
  full: 'Whole election',
  fullWithProofs: 'Whole election, every ballot proof',
  light: 'Light receipt check',
}

/** A verifier term with what it means under it: the term for an auditor, the sentence for everyone. */
const Explained = ({ term, plain }: { term: string; plain: string }) => (
  <>
    <Text as='span' data-testid='verifier-term'>
      {term}
    </Text>
    <Text fontSize='sm' fontWeight='normal' color='fg.muted' data-testid='verifier-plain'>
      {plain}
    </Text>
  </>
)

const BOUND = {
  true: { term: 'yes', plain: 'The freeze the wardens signed carries a fingerprint (the proofs root) of the counted ballots’ contents.' },
  false: { term: 'no', plain: 'This freeze is from before protocol 14: it carries no fingerprint of the counted ballots’ contents.' },
}

interface FateProps {
  receipt: NonNullable<VerificationReport['receipt']>
  light: boolean
  /** Anchored on the hub's own warden list: the fate is the hub's word, so never green or red. */
  selfConsistency: boolean
}

/** What a check found out about one package. */
export const ReceiptFate = ({ receipt, light, selfConsistency }: FateProps) => {
  const reasons: string[] = []
  // A package the log does not hold has no voter or exclusion to speak of.
  if (receipt.logged === false) reasons.push('it is not in the election’s log')
  else {
    if (receipt.finalForVoter === false) reasons.push('the same voter cast a later ballot, which replaces it')
    if (receipt.excluded === true) reasons.push('it was excluded from the count')
  }
  // Replaced by the voter's own later ballot, and nothing else: no fault, so no red.
  const replaced = !receipt.counted && receipt.logged !== false && receipt.finalForVoter === false && receipt.excluded !== true
  const palette = selfConsistency ? 'orange' : receipt.counted ? 'green' : replaced ? 'gray' : 'red'
  const fate = receipt.counted ? 'Counted' : replaced && !selfConsistency ? 'Replaced by a newer vote from the same voter' : 'Not counted'
  const label = selfConsistency ? `${fate} according to this hub's own warden list` : fate
  const finding = receipt.counted
    ? 'it is one of the ballots the results were added up from.'
    : reasons.length > 0
      ? `it is not one of the counted ballots: ${reasons.join(', and ')}.`
      : light
        ? 'it is not one of the counted ballots. The light check cannot tell why; run the full check to find out.'
        : 'it is not one of the counted ballots.'
  const sentence = selfConsistency
    ? `By the hub's own warden list, ${finding} This is not an independent check.`
    : finding.charAt(0).toUpperCase() + finding.slice(1)
  return (
    <Box
      border='1px solid'
      borderColor='border'
      borderRadius='md'
      p={4}
      data-testid='receipt-fate'
      data-counted={String(receipt.counted)}
      data-tone={palette}
      data-replaced={replaced || undefined}
    >
      <Flex align='center' gap={2} wrap='wrap'>
        <Text fontSize='md' fontWeight='bold'>
          This ballot
        </Text>
        {/* A box, not a Tag: tags clamp to one line, and the self-consistency label is long. */}
        <Box
          colorPalette={palette}
          bg='colorPalette.subtle'
          color='colorPalette.fg'
          borderRadius='sm'
          px={2}
          py={0.5}
          fontSize='md'
          fontWeight='bold'
          maxW='full'
        >
          {label}
        </Box>
      </Flex>
      <Text fontSize='sm' mt={1}>
        {sentence}
      </Text>
      {replaced && (
        <Text fontSize='sm' mt={1} data-testid='replaced-advice'>
          {REPLACED_ADVICE}
        </Text>
      )}
      {replaced && (
        <Text fontSize='sm' mt={1} data-testid='replaced-next'>
          {REPLACED_NEXT}
        </Text>
      )}
      {replaced && (
        <Text fontSize='sm' mt={1} color='fg.muted' data-testid='replaced-organizer'>
          {REPLACED_ORGANIZER}
        </Text>
      )}
      <Flex align='center' gap={2} mt={2} fontSize='xs' color='fg.muted' wrap='wrap'>
        <Text>Ballot fingerprint, for auditors</Text>
        <HashDisplay value={receipt.pkgDigest} copyLabel='Package digest' left={12} right={8} />
      </Flex>
    </Box>
  )
}

interface Props {
  report: VerificationReport
  /**
   * Whether the check's totals are the ones the hub publishes; `undefined` where no totals are
   * on the page. The totals themselves are drawn once, in the result block.
   */
  matchesPublished?: boolean
}

/**
 * One run's report: the verdict, what it means and its caveats, never a tally. Rendered only for
 * the run the page still asks about (see `useVerification`).
 */
export const ReportView = ({ report, matchesPublished }: Props) => {
  const view = presentReport(report)
  // A receipt's fields are answers only in a verified report; otherwise they are defaults.
  const fate = report.verdict === 'verified' ? report.receipt : null
  const consistency = consistencyText(report)
  return (
    <Stack gap={4} data-testid='verification-report' data-verdict={report.verdict} aria-live='polite'>
      {/* First, and apart from the verdict: the verdict below is about the election, not this ballot. */}
      {fate && <ReceiptFate receipt={fate} light={report.checkKind === 'light'} selfConsistency={view.selfConsistency} />}
      <Box>
        {fate && (
          <Text fontSize='sm' fontWeight='bold' mb={2} data-testid='verdict-scope'>
            {report.checkKind === 'light' ? 'The wardens’ signed list of counted ballots' : 'The election as a whole'}
          </Text>
        )}
        {/* A plain box, not a Tag: tags clamp to one line, and this label must never be cut short. */}
        <Box
          display='inline-block'
          colorPalette={view.tone}
          bg={view.tone === 'gray' ? 'transparent' : 'colorPalette.subtle'}
          color='colorPalette.fg'
          border='1px solid'
          borderColor={view.tone === 'gray' ? 'border.emphasized' : 'colorPalette.muted'}
          borderRadius='xl'
          px={4}
          py={2}
          fontSize='md'
          fontWeight='bold'
          lineHeight='short'
          maxW='full'
          data-testid='verdict-badge'
          data-tone={view.tone}
          data-self-consistency={view.selfConsistency ? 'true' : undefined}
        >
          {view.label}
        </Box>
        <Text mt={2} fontSize='sm'>
          {view.summary}
        </Text>
        {view.caveat && (
          <Flex align='flex-start' gap={2} mt={2} fontSize='sm' data-testid='verdict-caveat'>
            <Box fontSize='18px' lineHeight={1} mt='1px' color='orange.fg' aria-hidden>
              <LuTriangleAlert />
            </Box>
            <Text fontWeight='medium'>{view.caveat}</Text>
          </Flex>
        )}
      </Box>
      {view.showTally && matchesPublished !== undefined && (
        <Flex align='flex-start' gap={2} fontSize='sm' data-testid='check-match' data-match={String(matchesPublished)}>
          <Box fontSize='18px' lineHeight={1} mt='1px' color={matchesPublished ? 'green.fg' : 'red.fg'} aria-hidden>
            {matchesPublished ? <LuCircleCheck /> : <LuCircleAlert />}
          </Box>
          <Text fontWeight='medium'>
            {matchesPublished
              ? `The count your browser made ${TEXT.matches}.`
              : 'The count your browser made differs from the published results. The results on this page now show your browser’s numbers.'}
          </Text>
        </Flex>
      )}
      {report.error && (
        <Box bg='bg.muted' borderRadius='sm' p={3}>
          <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide'>
            {report.verdict === 'refuted' ? 'What failed' : 'What happened'}
          </Text>
          <Text fontFamily='mono' fontSize='sm' overflowWrap='anywhere' data-testid='report-error'>
            {report.error}
          </Text>
        </Box>
      )}
      {view.notes.some((note) => note !== view.caveat) && (
        <Box as='ul' pl={5} m={0} listStyleType='disc' fontSize='sm' color='fg.muted' aria-label='What this check covers'>
          {view.notes.filter((note) => note !== view.caveat).map((note) => (
            <Box as='li' key={note} mb={1}>
              {note}
            </Box>
          ))}
        </Box>
      )}
      <TechnicalDetails title={AUDIT_TITLE}>
        {view.auditorNotes.length > 0 && (
          <Box as='ul' pl={5} m={0} listStyleType='disc' fontSize='sm' color='fg.muted' aria-label='Limits of this check, in protocol terms'>
            {view.auditorNotes.map((note) => (
              <Box as='li' key={note} mb={1}>
                {note}
              </Box>
            ))}
          </Box>
        )}
        <DetailGrid columns={{ base: 1, sm: 2 }} gap={4}>
          <DetailRow label='Check'>{CHECKS[report.checkKind]}</DetailRow>
          <DetailRow label='Trust anchor'>
            <Text as='span' color={view.selfConsistency ? 'orange.fg' : undefined}>
              {trustSourceLabel(report.trustSource)}
            </Text>
            {report.trustListSha256 && (
              <Box>
                <HashDisplay value={report.trustListSha256} copyLabel='Trusted list SHA-256' left={12} right={8} />
              </Box>
            )}
          </DetailRow>
          {report.state && <DetailRow label='State the check proved'>{report.state.replace(/_/g, ' ')}</DetailRow>}
          {report.excludedCount !== null && <DetailRow label='Excluded ballots'>{report.excludedCount}</DetailRow>}
          <DetailRow label='Data received'>{bytes(report.bytesReceived)}</DetailRow>
          {consistency && (
            <DetailRow label='Partial sums'>
              <Box data-testid='report-consistency'>
                <Explained {...consistency} />
              </Box>
            </DetailRow>
          )}
          {report.bodiesBoundByFreeze !== null && (
            <DetailRow label='Ballot contents bound by the freeze'>
              <Box data-testid='report-bodies-bound' data-bound={String(report.bodiesBoundByFreeze)}>
                <Explained {...BOUND[`${report.bodiesBoundByFreeze}`]} />
              </Box>
            </DetailRow>
          )}
          {report.warnings.length > 0 && (
            <Box gridColumn='1 / -1' minW={0}>
              <DetailRow label='Warnings, in the verifier’s words'>
                <Stack as='ul' listStyleType='none' m={0} p={0} gap={2} data-testid='report-warnings'>
                  {report.warnings.map((w) => (
                    <li key={w} data-testid='report-warning'>
                      <Explained {...warningText(w)} />
                    </li>
                  ))}
                </Stack>
              </DetailRow>
            </Box>
          )}
          {report.manifestHead && (
            <DetailRow label='Manifest head'>
              <HashDisplay value={report.manifestHead} copyLabel='Manifest head' />
            </DetailRow>
          )}
          {report.paramsDigest && (
            <DetailRow label='Params digest'>
              <HashDisplay value={report.paramsDigest} copyLabel='Params digest' />
            </DetailRow>
          )}
        </DetailGrid>
      </TechnicalDetails>
    </Stack>
  )
}
