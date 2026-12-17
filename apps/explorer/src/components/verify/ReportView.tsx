import { Box, Flex, Stack, Text } from '@chakra-ui/react'
import type { FieldTally } from '~api/hooks'
import { TallyView } from '~components/election/TallyView'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { HashDisplay } from '~components/shared/HashDisplay'
import { Notice } from '~components/shared/Notice'
import type { VerificationReport } from '~types/api'
import { bytes } from '~utils/format'
import { presentReport, trustSourceLabel } from '~verify/present'

const CHECKS: Record<VerificationReport['checkKind'], string> = {
  full: 'Whole election',
  fullWithProofs: 'Whole election, every ballot proof',
  light: 'Light receipt check',
}

const CONSISTENCY: Record<NonNullable<VerificationReport['consistency']>, string> = {
  consistent: 'consistent',
  noCrossCheck: 'no cross-check',
}

const sameTally = (a: string[] | null | undefined, b: string[] | null | undefined) =>
  Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i])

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
  const palette = selfConsistency ? 'orange' : receipt.counted ? 'green' : 'red'
  const fate = receipt.counted ? 'Counted' : 'Not counted'
  const label = selfConsistency ? `${fate} according to this hub's own warden list` : fate
  const finding = receipt.counted
    ? 'it is in the counted set that the tally was computed from.'
    : reasons.length > 0
      ? `it is not in the counted set: ${reasons.join(', and ')}.`
      : light
        ? 'it is not in the counted set. The light check cannot tell why; run the full check to find out.'
        : 'it is not in the counted set.'
  const sentence = selfConsistency
    ? `By the hub's own warden list, ${finding} This is not an independent check.`
    : finding.charAt(0).toUpperCase() + finding.slice(1)

  return (
    <Box
      border='1px solid'
      borderColor='border'
      borderRadius='md'
      p={3}
      data-testid='receipt-fate'
      data-counted={String(receipt.counted)}
      data-tone={palette}
    >
      <Flex align='center' gap={2} wrap='wrap'>
        <Text fontSize='sm' fontWeight='bold'>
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
          fontSize='sm'
          fontWeight='medium'
          maxW='full'
        >
          {label}
        </Box>
      </Flex>
      <Box mt={1}>
        <HashDisplay value={receipt.pkgDigest} full copyLabel='Package digest' />
      </Box>
      <Text fontSize='sm' mt={1}>
        {sentence}
      </Text>
    </Box>
  )
}

interface Props {
  report: VerificationReport
  /** The report's tally as ballot fields (`useFieldTally` with the report's `paramsDigest`). */
  fields: FieldTally
  /** The hub's JSON tally, to flag a difference from what the check computed. */
  hubTally?: string[] | null
}

/**
 * One run's report: the verdict badge, what it means, the tally the check computed, and the
 * caveats. Rendered only for the run the page still asks about (see `useVerification`).
 */
export const ReportView = ({ report, fields, hubTally }: Props) => {
  const view = presentReport(report)
  return (
    <Stack gap={4} data-testid='verification-report' data-verdict={report.verdict} aria-live='polite'>
      <Box>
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
      </Box>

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

      {/* A receipt's fields are answers only in a verified report; otherwise they are defaults. */}
      {report.verdict === 'verified' && report.receipt && (
        <ReceiptFate receipt={report.receipt} light={report.checkKind === 'light'} selfConsistency={view.selfConsistency} />
      )}

      {view.showTally && report.tally && (
        <Box>
          <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={1}>
            {view.selfConsistency ? 'Tally recomputed by the check (not independently verified)' : 'Tally computed by the check'}
          </Text>
          <TallyView
            tally={report.tally}
            fields={fields}
            label='Tally computed by the check'
            lanesLabel='Packed lanes computed by the check'
            decodedNote={
              view.selfConsistency
                ? 'Decoded from the packed lanes with the policy of the parameters this check read from the hub.'
                : 'Decoded from the packed lanes with the policy bound to the parameters this check authenticated.'
            }
          />
          {hubTally !== undefined && !sameTally(report.tally, hubTally) && (
            <Box mt={2}>
              <Notice status='error' title='This differs from the tally the hub reports'>
                Trust the check, not the hub’s page.
              </Notice>
            </Box>
          )}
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
        {report.consistency && <DetailRow label='Partial sums'>{CONSISTENCY[report.consistency]}</DetailRow>}
        {report.excludedCount !== null && <DetailRow label='Excluded ballots'>{report.excludedCount}</DetailRow>}
        <DetailRow label='Data received'>{bytes(report.bytesReceived)}</DetailRow>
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

      {view.notes.length > 0 && (
        <Box as='ul' pl={5} m={0} listStyleType='disc' fontSize='sm' color='fg.muted' aria-label='What this check covers'>
          {view.notes.map((note) => (
            <Box as='li' key={note} mb={1}>
              {note}
            </Box>
          ))}
        </Box>
      )}
    </Stack>
  )
}
