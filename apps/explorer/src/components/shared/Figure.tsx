import { Box, Flex, Text } from '@chakra-ui/react'
import type { ReactNode } from 'react'

interface Props {
  icon: ReactNode
  label: ReactNode
  /** The number, or a short phrase when there is none. */
  value: ReactNode
  help?: ReactNode
  'data-testid'?: string
}

/** One headline number with an icon. The label may hold a glossary term, which a plain tile cannot. */
export const Figure = ({ icon, label, value, help, 'data-testid': testId }: Props) => (
  <Box bg='bg.panel' border='1px solid' borderColor='border' borderRadius='lg' p={4} minW={0} data-testid={testId}>
    <Flex align='center' gap={2} color='fg.muted'>
      <Box fontSize='18px' lineHeight={1} color='primary' aria-hidden>
        {icon}
      </Box>
      <Text fontSize='sm'>{label}</Text>
    </Flex>
    <Text fontFamily='mono' fontSize='2xl' fontWeight='medium' lineHeight='short' mt={2} overflowWrap='anywhere' data-testid='figure-value'>
      {value}
    </Text>
    {help && (
      <Text fontSize='xs' color='fg.muted' mt={1}>
        {help}
      </Text>
    )}
  </Box>
)
