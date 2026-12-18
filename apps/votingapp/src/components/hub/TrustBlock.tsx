import { Box, Button, Collapsible, Flex, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { TrustListEditor, TrustSummary } from '@vocdoni/wardens-ui'

/** The trust anchor every signed call is checked against, with the editor one click away. */
export const TrustBlock = () => {
  const [open, setOpen] = useState(false)
  return (
    <Box border='1px solid' borderColor='border' borderRadius='md' p={3}>
      <Collapsible.Root open={open} onOpenChange={(e) => setOpen(e.open)} lazyMount unmountOnExit>
        <Flex justify='space-between' align='flex-start' gap={3}>
          <Box minW={0}>
            <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={1}>
              Guardians this site trusts (wardens)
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
