import { Box, Clipboard, Flex, IconButton, Text } from '@chakra-ui/react'

interface Props {
  label: string
  value: string
  /** Shows only the start of the value: a link with a key should not be read off a shared screen. */
  secret?: boolean
  testId?: string
}

/** A link in a read-only row with a copy button. The button always copies the whole value. */
export const CopyField = ({ label, value, secret, testId }: Props) => {
  const cut = value.indexOf('#')
  const shown = secret && cut > 0 ? `${value.slice(0, cut + 7)}…` : value
  return (
    <Flex
      align='center'
      gap={2}
      border='1px solid'
      borderColor='border.emphasized'
      borderRadius='sm'
      bg='bg.panel'
      ps={3}
      pe={1}
      minH='44px'
      data-testid={testId}
      data-value={value}
    >
      <Box minW={0} flex='1'>
        <Text fontFamily='mono' fontSize='sm' truncate title={secret ? undefined : value}>
          {shown}
        </Text>
      </Box>
      <Clipboard.Root value={value}>
        <Clipboard.Trigger asChild>
          <IconButton size='sm' variant='ghost' aria-label={`Copy ${label.toLowerCase()}`}>
            <Clipboard.Indicator />
          </IconButton>
        </Clipboard.Trigger>
      </Clipboard.Root>
    </Flex>
  )
}
