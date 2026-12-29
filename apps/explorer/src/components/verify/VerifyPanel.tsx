import { Box, Button, Checkbox, Stack, Text } from '@chakra-ui/react'
import { bytes, Notice, PageSection, plural, Term } from '@vocdoni/wardens-ui'
import { LuShieldCheck } from 'react-icons/lu'
import { ReportView } from '~components/verify/ReportView'
import { PlanNote, RunProgress, TrustBlock } from '~components/verify/RunParts'
import type { ElectionDetail } from '~types/api'
import { proofCost, roughly, SELF_CONSISTENCY_LABEL } from '~verify/present'
import { AUTO_CHECK_MAX_BYTES, type ElectionCheck } from '~verify/useElectionCheck'

interface Props {
  election: Pick<ElectionDetail, 'state' | 'ballotCount'>
  check: ElectionCheck
  /** Whether the finished check's totals are the hub's; `undefined` until both are known. */
  matchesPublished?: boolean
}

/**
 * Starts the whole-election check and shows its verdict. The verdict belongs to one run: changing
 * the hub, the election, the trusted list or the proof option removes it.
 */
export const VerifyPanel = ({ election, check, matchesPublished }: Props) => {
  const { state, plan, selfCheck } = check
  const running = state.status === 'running'
  const blocked = plan ? !plan.allowed : false
  const ballots = plan?.ballotCount ?? election.ballotCount
  const cost = proofCost(ballots)
  return (
    <PageSection
      title='Check it yourself'
      subtitle='Your browser downloads the public log and adds up the counted ballots again. Nothing about you is sent.'
    >
      <Stack gap={4}>
        {election.state !== 'finished' && election.state !== 'failed' && (
          <Text fontSize='sm' data-testid='nothing-to-check'>
            Nothing to add up yet: this election has not finished, so a check now only answers &ldquo;Not closed
            yet&rdquo;. Come back once it has finished.
          </Text>
        )}
        <TrustBlock />
        <Checkbox.Root checked={check.checkBallotProofs} disabled={running} onCheckedChange={(e) => check.setWantProofs(e.checked === true)}>
          <Checkbox.HiddenInput />
          <Checkbox.Control />
          <Checkbox.Label>
            Check every ballot proof
            <Text as='span' display='block' fontSize='xs' color='fg.muted' fontWeight='normal' data-testid='proof-cost'>
              Optional. For {plural(ballots, 'ballot')}: about {bytes(cost.bytes)} more to download and {roughly(cost.ms)} of
              work in this browser. Without it, ballot validity rests on the hub and the wardens, who check each proof
              when a ballot arrives.
            </Text>
          </Checkbox.Label>
        </Checkbox.Root>
        {plan && <PlanNote plan={plan} />}
        {check.automatic && (
          <Text fontSize='sm' color='fg.muted' data-testid='auto-check'>
            Your browser started this check by itself when the page opened, because this election is small. You can run it
            again.
          </Text>
        )}
        {check.tooLargeForAuto && state.status === 'idle' && (
          <Text fontSize='sm' data-testid='auto-check-skipped'>
            Not checked yet: this election is {plan?.estimatedBytes == null ? 'of unknown size' : 'large'}, and only
            downloads up to {bytes(AUTO_CHECK_MAX_BYTES)} start by themselves. Press the button to check it.
          </Text>
        )}
        {running ? (
          <RunProgress progress={state.progress} onCancel={check.cancel} />
        ) : (
          <Box>
            {selfCheck ? (
              <Stack gap={2}>
                <Notice status='warning' title='No trusted wardens list for this hub'>
                  Add one above to verify. Without a <Term id='trusted-wardens'>list</Term> you can only run a{' '}
                  <Term id='self-consistency'>self-consistency check</Term>, which a dishonest hub would pass.
                </Notice>
                <Button variant='outline' colorPalette='orange' onClick={check.run} disabled={blocked} alignSelf='flex-start'>
                  Run a self-consistency check
                </Button>
              </Stack>
            ) : (
              <Button onClick={check.run} disabled={!check.canRun || blocked} alignSelf='flex-start'>
                <LuShieldCheck /> {state.status === 'idle' ? 'Verify this election' : 'Verify again'}
              </Button>
            )}
            {check.listError && (
              <Text fontSize='sm' color='red.fg' mt={2}>
                Fix the trusted list above to run a check.
              </Text>
            )}
          </Box>
        )}
        {state.status === 'error' && (
          <Notice status='error' title='The check could not start'>
            {state.message}
          </Notice>
        )}
        {state.status === 'done' && (
          <Box borderTop='1px solid' borderColor='border' pt={4}>
            <ReportView report={state.report} matchesPublished={matchesPublished} />
          </Box>
        )}
        {state.status === 'idle' && selfCheck && (
          <Text fontSize='xs' color='fg.muted'>
            A self-consistency check is never shown as “verified”. A pass reads: “{SELF_CONSISTENCY_LABEL}”.
          </Text>
        )}
      </Stack>
    </PageSection>
  )
}
