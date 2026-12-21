import { Box, Flex, Skeleton, Text } from '@chakra-ui/react'
import { WardensSDK } from '@vocdoni/wardens-sdk'
import { usePolicy, useVerificationPlan, type MetadataState } from '~api/hooks'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { count, decimal, HashDisplay, HubReported, Notice, PageSection, useInfo, utc } from '@vocdoni/wardens-ui'
import { TechnicalDetails, TechnicalField } from '~components/shared/TechnicalDetails'
import { LAYOUT_NAMES, layoutRule } from '~election/present'
import { protocolRows, type ProtocolRow } from '~election/protocol'
import type { ElectionDetail } from '~types/api'
import { ballotRules, valueRange } from '~utils/ballotMode'

const yes = (value: boolean) => (value ? 'yes' : 'no')

/** Protocol rows: the value, and under it what it is and where it comes from. */
export const ProtocolRows = ({ rows }: { rows: ProtocolRow[] }) => (
  <>
    {rows.map((row) => (
      <DetailRow key={row.id} label={row.label}>
        <Box data-testid={`protocol-${row.id}`}>
          {row.hash ? (
            <Flex align='center' gap={2} wrap='wrap' data-testid='protocol-value'>
              <HashDisplay value={row.hash} copyLabel={row.label} />
              <HubReported />
            </Flex>
          ) : (
            <Text as='span' data-testid='protocol-value'>
              {row.value}
            </Text>
          )}
          <Text fontSize='xs' fontWeight='normal' color='fg.muted'>
            {row.note}
          </Text>
        </Box>
      </DetailRow>
    ))}
  </>
)

/** The organizer-signed parameters: who may vote, when, and how many wardens it takes. */
export const ParamsPanel = ({ election, metadata }: { election: ElectionDetail; metadata?: MetadataState }) => {
  const { params } = election
  const eligibility = params.eligibility
  // The signed numFields and maxValue are the packing; the served policy has the ballot.
  const policy = usePolicy(election.electionId)
  const doc = metadata?.status === 'ok' ? metadata.doc : undefined
  const info = useInfo()
  // Without proofs: the same plan the check on the Results tab reads, so it costs no request.
  const plan = useVerificationPlan(election.electionId, false, true)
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
        <DetailRow label='Tally threshold (θ)'>
          {election.theta} of {election.nu} wardens needed to open the totals
        </DetailRow>
        <DetailRow label='Custody quorum (q)'>
          {election.quorumQ} of {election.nu} wardens needed to store a ballot
        </DetailRow>
      </DetailGrid>

      <Box mt={6} pt={4} borderTop='1px solid' borderColor='border.muted' data-testid='ballot-mode'>
        <Text fontSize='sm' fontWeight='bold' mb={1}>
          Ballot
        </Text>
        <Text fontSize='xs' color='fg.muted' mb={4}>
          What a voter fills in, from the policy this hub serves. The signed parameters commit to these rules by their
          digest, and every ballot proves it follows them.
        </Text>
        {doc && (
          <DetailGrid mb={4}>
            <DetailRow label='Layout'>
              <span data-testid='ballot-layout' data-kind={doc.layout.kind}>
                {LAYOUT_NAMES[doc.layout.kind]}: {layoutRule(doc.metadata.layout).toLowerCase()}
              </span>
            </DetailRow>
            {doc.layout.groupSize !== null && (
              <DetailRow label='Shown in groups of'>
                <span data-testid='ballot-group-size'>
                  {doc.layout.groupSize} (a presentation hint of the description; no check reads it)
                </span>
              </DetailRow>
            )}
          </DetailGrid>
        )}
        {policy.data ? (
          <DetailGrid mb={6}>
            <DetailRow label='Ballot fields'>
              <span data-testid='ballot-fields'>{policy.data.mode.numFields}</span>
            </DetailRow>
            <DetailRow label='Value per field'>{valueRange(policy.data)}</DetailRow>
            <DetailRow label='Sum of a ballot'>
              <span data-testid='ballot-sum'>
                {decimal(String(policy.data.mode.minValueSum))} to{' '}
                {policy.data.mode.costFromWeight ? 'the voter’s weight' : decimal(String(policy.data.mode.maxValueSum))}
              </span>
            </DetailRow>
            <DetailRow label='Different values'>{yes(policy.data.mode.uniqueValues)}</DetailRow>
            <DetailRow label='Cost exponent'>{policy.data.mode.costExponent}</DetailRow>
            <DetailRow label='Weighted'>
              {yes(policy.data.mode.weighted)}
              {policy.data.mode.costFromWeight ? ', limit from the weight' : ''}
            </DetailRow>
            <DetailRow label='Maximum voter weight'>
              <span data-testid='max-weight'>{decimal(String(policy.data.maxWeight))}</span>
            </DetailRow>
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
          The ballot’s fields travel packed into lanes. The lanes and the lane maximum are the “fields” and “maximum
          value” of the signed parameters, and what the wardens sum.
        </Text>
      </Box>

      <Box mt={6} pt={4} borderTop='1px solid' borderColor='border.muted' data-testid='protocol-panel'>
        <Text fontSize='sm' fontWeight='bold' mb={1}>
          Protocol and proofs
        </Text>
        <Text fontSize='xs' color='fg.muted' mb={4}>
          Which version of the protocol this hub speaks, which version of the ballot proofs this election uses, and how
          large a sealed ballot and its proof are.
        </Text>
        <DetailGrid columns={{ base: 1, sm: 2 }}>
          <ProtocolRows rows={protocolRows({ hubProtocol: info.data?.protocolVersion, sdk: WardensSDK.protocol, suite: election.proofSuite, plan: plan.data })} />
        </DetailGrid>
      </Box>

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
