import { Box, Flex, Text } from '@chakra-ui/react'
import { parseDecimal } from '@vocdoni/wardens-sdk'
import { decimal } from '@vocdoni/wardens-ui'

/** Share of the largest field, as a percentage, computed on exact integers. */
const share = (value: string, max: bigint): number => {
  if (max === 0n) return 0
  try {
    return Number((parseDecimal(value) * 10_000n) / max) / 100
  } catch {
    return 0
  }
}

/**
 * One total per ballot field, or per packed lane of a verified election (`unit`). Without a
 * description a field has no name: what field 0 means is the organizer's convention. Values stay
 * exact decimal strings; only the bar length is approximate.
 */
export const TallyList = ({ tally, label, unit = 'Field' }: { tally: string[]; label: string; unit?: 'Field' | 'Lane' }) => {
  let max = 0n
  try {
    max = tally.reduce((m, v) => (parseDecimal(v) > m ? parseDecimal(v) : m), 0n)
  } catch {
    max = 0n
  }
  return (
    <Box as='dl' aria-label={label} data-tally-unit={unit.toLowerCase()} m={0}>
      {tally.map((value, i) => (
        <Flex key={i} align='center' gap={3} py={1.5} borderBottom='1px solid' borderColor='border.muted'>
          <Text as='dt' fontSize='sm' color='fg.muted' w='64px' flexShrink={0}>
            {unit} {i}
          </Text>
          <Box flex='1' h='6px' borderRadius='full' bg='bg.muted' overflow='hidden' aria-hidden>
            <Box h='full' w={`${share(value, max)}%`} bg='primary' borderRadius='full' />
          </Box>
          <Text
            as='dd'
            m={0}
            fontFamily='mono'
            fontSize='md'
            fontWeight='bold'
            fontVariantNumeric='tabular-nums'
            textAlign='end'
            title={value}
            data-testid='tally-value'
            data-value={value}
            overflowWrap='anywhere'
          >
            {decimal(value)}
          </Text>
        </Flex>
      ))}
    </Box>
  )
}
