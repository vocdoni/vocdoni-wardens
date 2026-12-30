import { Box, Button, Clipboard, Collapsible, Flex, IconButton, Progress, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { bytes, count, Notice, plural, Term, TrustListEditor, TrustSummary, useHub } from '@vocdoni/wardens-ui'
import { TechnicalDetails } from '~components/shared/TechnicalDetails'
import type { VerificationPlan, VerificationProgress } from '~types/api'

/**
 * The trust anchor of the next run, shown before it starts: in a sentence, with the list's source
 * and fingerprint for auditors and the editor one click away.
 */
export const TrustBlock = () => {
  const [open, setOpen] = useState(false)
  const { resolved } = useHub().trust
  return (
    <Box border='1px solid' borderColor='border' borderRadius='md' p={3} data-testid='trust-block'>
      <Collapsible.Root open={open} onOpenChange={(e) => setOpen(e.open)} lazyMount unmountOnExit>
        <Flex justify='space-between' align='flex-start' gap={3}>
          <Box minW={0}>
            <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={1}>
              Who this check trusts
            </Text>
            {!open && resolved.status === 'ready' && (
              <Text fontSize='sm' data-testid='trust-plain'>
                A check believes only the {plural(resolved.wardens, 'warden')}{' '}
                {resolved.source === 'user' ? 'you listed' : 'named by whoever runs this site'}: what they signed counts,
                whatever the server that collects the ballots says. Those wardens are the{' '}
                <Term id='trusted-wardens'>trusted wardens list</Term>.
              </Text>
            )}
            {!open && resolved.status !== 'ready' && <TrustSummary />}
          </Box>
          <Collapsible.Trigger asChild>
            <Button size='xs' variant='outline' flexShrink={0}>
              {open ? 'Done' : 'Change the list'}
            </Button>
          </Collapsible.Trigger>
        </Flex>
        <Collapsible.Content>
          <Box pt={2}>
            <TrustListEditor />
          </Box>
        </Collapsible.Content>
      </Collapsible.Root>
      {/* Not lazy: the fingerprint stays in the page for whoever looks for it. */}
      {!open && resolved.status === 'ready' && (
        <TechnicalDetails title='For auditors: where the list comes from, and its fingerprint'>
          <TrustSummary />
        </TechnicalDetails>
      )}
    </Box>
  )
}

// The bar starts again in each pass, so the phase is named with it; `proofs` counts bodies.
const PHASES: Record<VerificationProgress['phase'], string> = {
  batches: 'Checking the log',
  revisit: 'Going through the log again',
  proofs: 'Checking the ballots',
}

/** Progress of a running check, with the way out. */
export const RunProgress = ({ progress, onCancel }: { progress: VerificationProgress | null; onCancel: () => void }) => {
  const total = progress?.batchesTotal ?? 0
  const done = progress?.batchesDone ?? 0
  const value = total > 0 ? Math.min(100, (done / total) * 100) : null
  return (
    <Box data-testid='verification-progress' role='status' aria-live='polite'>
      <Flex justify='space-between' align='center' gap={3} mb={2}>
        <Text fontSize='sm'>
          {progress
            ? `${PHASES[progress.phase]} · ${progress.phase === 'proofs' ? 'ballot' : 'group'} ${count(done)} of ${count(total)}${
                progress.proofsChecked > 0 ? ` · ${count(progress.proofsChecked)} ballot proofs checked` : ''
              }`
            : 'Starting the verifier…'}
        </Text>
        <Button size='xs' variant='outline' onClick={onCancel}>
          Cancel
        </Button>
      </Flex>
      <Progress.Root value={value} size='sm' colorPalette='green' aria-label='Verification progress'>
        <Progress.Track>
          <Progress.Range />
        </Progress.Track>
      </Progress.Root>
      <Text fontSize='xs' color='fg.muted' mt={2}>
        The check runs in this browser, in a background worker. You can keep reading the page.
      </Text>
    </Box>
  )
}

/** What a check will download, or why it will not run here and what to run instead. */
export const PlanNote = ({ plan }: { plan: VerificationPlan }) =>
  plan.allowed ? (
    <Text fontSize='sm' color='fg.muted' data-testid='verification-plan'>
      The check reads {plural(plan.ballotCount, 'sealed ballot')}
      {plan.estimatedBytes !== null ? `, about ${bytes(plan.estimatedBytes)} to download` : ''}.
    </Text>
  ) : (
    <Box data-testid='verification-too-large'>
      <Notice status='warning' title='Too large to verify in a browser'>
        This election has {count(plan.ballotCount)} ballots. The in-browser limit is {count(plan.maxBallots)}
        {plan.checkBallotProofs ? ' when every ballot proof is checked' : ''}. Run the same check natively:
      </Notice>
      <Flex mt={2} gap={2} align='flex-start' bg='bg.code' color='fg.code' borderRadius='sm' p={3}>
        <Text as='code' fontFamily='mono' fontSize='xs' overflowWrap='anywhere' flex='1'>
          {plan.cliCommand}
        </Text>
        <Clipboard.Root value={plan.cliCommand}>
          <Clipboard.Trigger asChild>
            <IconButton size='2xs' variant='ghost' aria-label='Copy command' color='fg.code' _hover={{ bg: 'whiteAlpha.200' }}>
              <Clipboard.Indicator />
            </IconButton>
          </Clipboard.Trigger>
        </Clipboard.Root>
      </Flex>
    </Box>
  )
