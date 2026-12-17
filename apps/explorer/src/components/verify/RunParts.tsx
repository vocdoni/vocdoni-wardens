import { Box, Button, Clipboard, Collapsible, Flex, IconButton, Progress, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { TrustListEditor, TrustSummary } from '~components/hub/TrustListEditor'
import { Notice } from '~components/shared/Notice'
import type { VerificationPlan, VerificationProgress } from '~types/api'
import { bytes, count } from '~utils/format'

/** The trust anchor of the next run, shown before it starts, with the editor one click away. */
export const TrustBlock = () => {
  const [open, setOpen] = useState(false)
  return (
    <Box border='1px solid' borderColor='border' borderRadius='md' p={3}>
      <Collapsible.Root open={open} onOpenChange={(e) => setOpen(e.open)} lazyMount unmountOnExit>
        <Flex justify='space-between' align='flex-start' gap={3}>
          <Box minW={0}>
            <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={1}>
              Trust anchor
            </Text>
            {!open && <TrustSummary />}
          </Box>
          <Collapsible.Trigger asChild>
            <Button size='xs' variant='outline' flexShrink={0}>
              {open ? 'Done' : 'Change'}
            </Button>
          </Collapsible.Trigger>
        </Flex>
        <Collapsible.Content>
          <Box pt={2}>
            <TrustListEditor />
          </Box>
        </Collapsible.Content>
      </Collapsible.Root>
    </Box>
  )
}

// The bar starts again in the second pass, so the phase is named with it.
const PHASES: Record<VerificationProgress['phase'], string> = {
  batches: 'Checking batches',
  revisit: 'Revisiting batches',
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
            ? `${PHASES[progress.phase]} · Batch ${count(done)} of ${count(total)}${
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
      {count(plan.ballotCount)} ballots in {count(plan.batchCount)} batches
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
