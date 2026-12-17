import { Box, Skeleton, Text } from '@chakra-ui/react'
import { usePolicy } from '~api/hooks'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { HashDisplay } from '~components/shared/HashDisplay'
import { PageSection } from '~components/shared/PageSection'
import { HubReported, Notice } from '~components/shared/Notice'
import { TechnicalDetails, TechnicalField } from '~components/shared/TechnicalDetails'
import type { ElectionDetail } from '~types/api'
import { ballotRules, valueRange } from '~utils/ballotMode'
import { count, decimal, utc } from '~utils/format'

/** The organizer-signed parameters: who may vote, when, and how many wardens it takes. */
export const ParamsPanel = ({ election }: { election: ElectionDetail }) => {
  const { params } = election
  const eligibility = params.eligibility
  // A verified election's signed numFields and maxValue are its packing; the policy has the ballot.
  const policy = usePolicy(election.electionId, election.verified)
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
        {!election.verified && (
          <>
            <DetailRow label='Ballot fields'>{election.numFields}</DetailRow>
            <DetailRow label='Maximum value per field'>
              <Text as='span' fontFamily='mono' title={election.maxValue} data-testid='max-value'>
                {decimal(election.maxValue)}
              </Text>
            </DetailRow>
          </>
        )}
        <DetailRow label='Ballot validity'>
          {election.verified ? 'Proved per ballot (verified mode)' : 'Not proved (stock)'}
        </DetailRow>
      </DetailGrid>

      {election.verified && (
        <Box mt={6} pt={4} borderTop='1px solid' borderColor='border.muted' data-testid='ballot-mode'>
          <Text fontSize='sm' fontWeight='bold' mb={1}>
            Ballot
          </Text>
          <Text fontSize='xs' color='fg.muted' mb={4}>
            What a voter fills in, from the policy this hub serves. The signed parameters commit to these rules by
            their digest, and carry only the packing.
          </Text>
          {policy.data ? (
            <DetailGrid mb={6}>
              <DetailRow label='Ballot fields'>
                <span data-testid='ballot-fields'>{policy.data.mode.numFields}</span>
              </DetailRow>
              <DetailRow label='Value per field'>{valueRange(policy.data)}</DetailRow>
              <DetailRow label='Maximum voter weight'>{decimal(String(policy.data.maxWeight))}</DetailRow>
              <Box gridColumn='1 / -1' minW={0}>
                <Text fontSize='xs' color='texts.subtle' textTransform='uppercase' letterSpacing='wide' mb={1}>
                  Ballot rules
                </Text>
                <Box as='ul' pl={5} m={0} listStyleType='disc' fontSize='sm' aria-label='Ballot rules'>
                  {ballotRules(policy.data).map((rule) => (
                    <li key={rule}>{rule}</li>
                  ))}
                </Box>
              </Box>
            </DetailGrid>
          ) : policy.isPending ? (
            <Skeleton height='48px' mb={6} />
          ) : (
            <Box mb={6}>
              <Notice status='warning' title='The ballot’s fields and rules are not shown'>
                {policy.isError
                  ? 'The ballot policy could not be read from this hub.'
                  : 'This hub serves no ballot policy for the election.'}{' '}
                Only the packing below is known.
              </Notice>
            </Box>
          )}
          <DetailGrid>
            <DetailRow label='Packed lanes'>
              <span data-testid='packed-lanes'>{election.numFields}</span>
            </DetailRow>
            <DetailRow label='Lane maximum'>
              <Text as='span' fontFamily='mono' title={election.maxValue} data-testid='max-value'>
                {decimal(election.maxValue)}
              </Text>
            </DetailRow>
            {policy.data && (
              <DetailRow label='Fields per lane'>
                Up to {policy.data.packing.slots}, {policy.data.packing.bits} bits each
              </DetailRow>
            )}
          </DetailGrid>
          <Text fontSize='xs' color='fg.muted' mt={3}>
            The ballot’s fields travel packed into lanes. The lanes and the lane maximum are the “fields” and
            “maximum value” of the signed parameters, and what the wardens sum.
          </Text>
        </Box>
      )}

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
