import { Box, Text } from '@chakra-ui/react'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { HashDisplay } from '~components/shared/HashDisplay'
import { PageSection } from '~components/shared/PageSection'
import { HubReported } from '~components/shared/Notice'
import { TechnicalDetails, TechnicalField } from '~components/shared/TechnicalDetails'
import type { ElectionDetail } from '~types/api'
import { count, decimal, utc } from '~utils/format'

/** The organizer-signed parameters: who may vote, when, and how many wardens it takes. */
export const ParamsPanel = ({ election }: { election: ElectionDetail }) => {
  const { params } = election
  const eligibility = params.eligibility
  return (
    <PageSection
      title='Parameters'
      subtitle='Fixed by the organizer’s signature when the election was created.'
      right={<HubReported />}
    >
      <DetailGrid>
        <DetailRow label='Voting opens'>{utc(election.start)}</DetailRow>
        <DetailRow label='Voting ends'>{utc(election.end)}</DetailRow>
        <DetailRow label='Eligibility'>
          {eligibility.type === 'census'
            ? `Census of ${count(eligibility.size)} voters`
            : `CSP credentials, up to ${count(eligibility.maxVoters)} voters`}
        </DetailRow>
        <DetailRow label='Committee (ν)'>{election.nu} wardens</DetailRow>
        <DetailRow label='Tally threshold (θ)'>{election.theta} partial sums</DetailRow>
        <DetailRow label='Custody quorum (q)'>{election.quorumQ} acknowledgements</DetailRow>
        <DetailRow label='Ballot fields'>{election.numFields}</DetailRow>
        <DetailRow label='Maximum value per field'>
          <Text as='span' fontFamily='mono' title={election.maxValue} data-testid='max-value'>
            {decimal(election.maxValue)}
          </Text>
        </DetailRow>
        <DetailRow label='Ballot validity'>
          {election.verified ? 'Proved per ballot (verified mode)' : 'Not proved (stock)'}
        </DetailRow>
      </DetailGrid>

      <Box mt={4}>
        <TechnicalDetails title='Keys, digests and signed bytes'>
          <DetailGrid columns={{ base: 1, md: 2 }} gap={4}>
            <TechnicalField label='Organizer public key'>
              <HashDisplay value={election.organizerPk} copyLabel='Organizer public key' left={16} right={12} />
            </TechnicalField>
            <TechnicalField label={eligibility.type === 'census' ? 'Census root' : 'CSP public key'}>
              <HashDisplay
                value={eligibility.type === 'census' ? eligibility.root : eligibility.cspPk}
                copyLabel={eligibility.type === 'census' ? 'Census root' : 'CSP public key'}
                left={16}
                right={12}
              />
            </TechnicalField>
            <TechnicalField label='Ballot rules digest'>
              <HashDisplay value={params.ballotRules} copyLabel='Ballot rules digest' left={16} right={12} />
            </TechnicalField>
            <TechnicalField label='Key set digest'>
              <HashDisplay value={election.keySetDigest} copyLabel='Key set digest' left={16} right={12} />
            </TechnicalField>
            <TechnicalField label='Log head'>
              <HashDisplay value={election.logHead} copyLabel='Log head' left={16} right={12} />
            </TechnicalField>
            <TechnicalField label='Manifest head'>
              <HashDisplay value={election.manifestHead} copyLabel='Manifest head' left={16} right={12} />
            </TechnicalField>
            <TechnicalField label='Organizer nonce'>
              <HashDisplay value={params.organizerNonce} copyLabel='Organizer nonce' left={16} right={12} />
            </TechnicalField>
            <TechnicalField label='Params version and flags'>
              version {params.version}, flags {params.flags}
            </TechnicalField>
          </DetailGrid>
          <TechnicalField label='Canonical params (hex)'>
            <HashDisplay value={election.paramsHex} full copyLabel='Params hex' />
          </TechnicalField>
        </TechnicalDetails>
      </Box>
    </PageSection>
  )
}
