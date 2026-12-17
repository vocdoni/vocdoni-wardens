import { Box, Button, Checkbox, Stack, Text } from '@chakra-ui/react'
import { useMemo, useState } from 'react'
import { LuShieldCheck } from 'react-icons/lu'
import { useResult, useVerificationPlan } from '~api/hooks'
import { Notice } from '~components/shared/Notice'
import { PageSection } from '~components/shared/PageSection'
import { PlanNote, RunProgress, TrustBlock } from '~components/verify/RunParts'
import { ReportView } from '~components/verify/ReportView'
import { useHub } from '~contexts/HubContext'
import type { ElectionDetail } from '~types/api'
import { SELF_CONSISTENCY_LABEL } from '~verify/present'
import type { RunKey } from '~verify/run'
import { useVerification } from '~verify/useVerification'

/**
 * Re-checks the whole election in the browser. The verdict shown belongs to one run: changing
 * the hub, the election, the trusted list or the proof option removes it.
 */
export const VerifyPanel = ({ election }: { election: ElectionDetail }) => {
  const { hubUrl, sdk, trust } = useHub()
  const { resolved } = trust
  const [wantProofs, setWantProofs] = useState(false)
  const checkBallotProofs = wantProofs && election.verified
  const electionId = election.electionId

  // The question the page asks now: with the selected list, or, without one, against the hub.
  const key = useMemo((): RunKey | undefined => {
    const base = { hubUrl, electionId, checkBallotProofs, kind: 'full' as const, receipt: null }
    if (resolved.status === 'ready') {
      return { ...base, trustSource: resolved.source, trustListSha256: resolved.sha256 }
    }
    return resolved.status === 'none' ? { ...base, trustSource: 'hub', trustListSha256: null } : undefined
  }, [hubUrl, electionId, checkBallotProofs, resolved])

  const { state, start, cancel } = useVerification(useMemo(() => (key ? [key] : []), [key]))
  const plan = useVerificationPlan(electionId, checkBallotProofs, true)
  const hubResult = useResult(electionId, state.status === 'done')

  const run = () => {
    if (!key) return
    start(key, async (signal, onProgress) => {
      await sdk.init()
      const listed = resolved.status === 'ready'
      if (listed) sdk.setTrustedWardens(resolved.text, resolved.source)
      else sdk.clearTrustedWardens()
      // Without a list the SDK checks against the hub's own wardens only when asked to.
      return sdk.verifyElection(electionId, { checkBallotProofs, onProgress, signal, selfConsistency: !listed })
    })
  }

  const running = state.status === 'running'
  const blocked = plan.data ? !plan.data.allowed : false
  const selfCheck = resolved.status === 'none'

  return (
    <PageSection
      title='Verify this election'
      subtitle='Re-check what the hub serves, in your browser, with the protocol’s own verifier.'
    >
      <Stack gap={4}>
        <TrustBlock />

        <Checkbox.Root
          checked={checkBallotProofs}
          disabled={!election.verified || running}
          onCheckedChange={(e) => setWantProofs(e.checked === true)}
        >
          <Checkbox.HiddenInput />
          <Checkbox.Control />
          <Checkbox.Label>
            Check every ballot proof
            <Text as='span' display='block' fontSize='xs' color='fg.muted' fontWeight='normal'>
              {election.verified
                ? 'Slower. Without it, ballot validity rests on the wardens, who check each proof on admission.'
                : 'Stock elections carry no ballot proofs.'}
            </Text>
          </Checkbox.Label>
        </Checkbox.Root>

        {plan.data && <PlanNote plan={plan.data} />}

        {running ? (
          <RunProgress progress={state.progress} onCancel={cancel} />
        ) : (
          <Box>
            {selfCheck ? (
              <Stack gap={2}>
                <Notice status='warning' title='No trusted-wardens list for this hub'>
                  Add one above to verify. Without a list you can only check the hub against its own warden list, which
                  a dishonest hub would pass.
                </Notice>
                <Button variant='outline' colorPalette='orange' onClick={run} disabled={blocked} alignSelf='flex-start'>
                  Run a self-consistency check
                </Button>
              </Stack>
            ) : (
              <Button onClick={run} disabled={!key || blocked} alignSelf='flex-start'>
                <LuShieldCheck /> {state.status === 'idle' ? 'Verify this election' : 'Verify again'}
              </Button>
            )}
            {resolved.status === 'error' && (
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
            <ReportView
              report={state.report}
              context={{ electionVerified: election.verified }}
              hubTally={hubResult.data ? hubResult.data.tally : undefined}
            />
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
