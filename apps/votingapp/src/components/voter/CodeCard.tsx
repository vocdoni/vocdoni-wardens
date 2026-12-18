import { Box, Button, Flex, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { Plain } from '~components/help/Plain'
import { LuCheck, LuCopy, LuExternalLink } from 'react-icons/lu'

/** What the code is for. It never promises "counted": a later vote of the same voter replaces this one. */
export const CODE_NOTE =
  'Keep it to check later. It lets you see that your ballot arrived and whether it is the one that counts. It does not show how you voted.'
export const REPLACED_NOTE =
  'This is the code of your new vote. The code of your earlier vote now shows “replaced by a newer vote” on the explorer. That is expected: only your last vote counts.'

interface Props {
  code: string
  /** Where the explorer checks this code: `/verify#<code>`. */
  href: string
  /** The ballot of this code replaced an earlier one of the same voter. */
  replaced?: boolean
  /** queued: not stored by the wardens yet; refused: never stored, with `refusal` in plain words. */
  state?: 'queued' | 'stored' | 'refused'
  refusal?: string
}

export const QUEUED_NOTE = 'Not stored yet. Waiting for the wardens to store your ballot; keep this code.'
export const STORED_NOTE = 'Stored by the wardens.'

/** The verification code of a sent ballot: one string to copy, or to open on the explorer. */
export const CodeCard = ({ code, href, replaced, state, refusal }: Props) => {
  // `false` when the browser refused: the code can still be selected by hand.
  const [copied, setCopied] = useState<boolean>()
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
    } catch {
      setCopied(false)
    }
    setTimeout(() => setCopied(undefined), 2500)
  }
  return (
  // `ph-no-capture`: a session replay must never record a voter's code.
  <Box className='ph-no-capture' border='1px solid' borderColor='border' borderRadius='lg' bg='bg.subtle' p={4} data-testid='code-card'>
    <Text role='status' aria-live='polite' fontSize='sm' fontWeight='medium' mb={2} data-testid='code-state' data-state={state ?? 'stored'}>
      {state === 'queued' ? QUEUED_NOTE : state === 'refused' ? `Not stored: ${refusal ?? 'the service refused it'}. You can vote again.` : STORED_NOTE}
    </Text>
    <Text fontSize='sm' fontWeight='medium' mb={2}>
      Your {replaced ? 'new ' : ''}
      <Plain id='code'>verification code</Plain>
    </Text>
    <Text fontFamily='mono' fontSize='sm' lineHeight={1.7} wordBreak='break-all' userSelect='all' data-testid='verification-code'>
      {code}
    </Text>
    <Flex gap={2} mt={3} wrap='wrap'>
      <Button size='sm' variant='outline' onClick={() => void copy()} data-testid='copy-code'>
        {copied ? <LuCheck /> : <LuCopy />} {copied === false ? 'Copying is not allowed here' : copied ? 'Copied' : 'Copy the code'}
      </Button>
      <Button asChild size='sm' variant='outline'>
        <a href={href} target='_blank' rel='noreferrer' data-testid='check-code'>
          Check it on the explorer <LuExternalLink />
        </a>
      </Button>
    </Flex>
    <Text fontSize='sm' color='fg.muted' mt={3} data-testid='code-note'>
      {CODE_NOTE}
    </Text>
    {replaced && (
      <Text fontSize='sm' mt={2} data-testid='replaced-note'>
        {REPLACED_NOTE}
      </Text>
    )}
  </Box>
  )
}
