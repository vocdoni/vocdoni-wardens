import { Box, Button, Flex, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { Term } from '@vocdoni/wardens-ui'
import { LuCheck, LuCopy, LuExternalLink } from 'react-icons/lu'

interface Props {
  code: string
  /** Where the explorer checks this code: `/verify#<code>`. */
  href: string
}

/** The verification code of a sent ballot: one string to copy, or to open on the explorer. */
export const CodeCard = ({ code, href }: Props) => {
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
    <Text fontSize='sm' fontWeight='medium' mb={2}>
      Your <Term id='receipt'>verification code</Term>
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
    <Text fontSize='sm' color='fg.muted' mt={3}>
      Keep it to check later. It shows that your sealed ballot was logged and counted. It does not show how you voted.
    </Text>
  </Box>
  )
}
