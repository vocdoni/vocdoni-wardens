import { Box, Flex, Grid, Text } from '@chakra-ui/react'
import { Link as RouterLink } from 'react-router'
import { WardenConnection, wardenName, WardenSeen } from '~components/warden/wardenStatus'
import type { WardenInfo } from '~types/api'

/** The hub's wardens side by side: who is online now, which says nothing of their work. Each one opens its page. */
export const WardenStrip = ({ wardens }: { wardens: WardenInfo[] }) => (
  <Grid as='ul' aria-label='Wardens' listStyleType='none' m={0} p={0} gap={2} templateColumns='repeat(auto-fill, minmax(190px, 1fr))' data-testid='warden-strip'>
    {wardens.map((w) => (
      <Box as='li' key={w.wardenId} minW={0}>
        <Box
          asChild
          display='block'
          p={3}
          border='1px solid'
          borderColor='border'
          borderRadius='sm'
          color='inherit'
          textDecoration='none'
          _hover={{ bg: 'bg.muted' }}
          _focusVisible={{ outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' }}
        >
          <RouterLink to={`/wardens/${w.wardenId}`}>
            <Flex justify='space-between' align='center' gap={2}>
              <Text fontSize='sm' fontWeight='bold' truncate title={wardenName(w)}>
                {wardenName(w)}
              </Text>
            </Flex>
            <Box mt={1}>
              <WardenConnection connected={w.connected} />
            </Box>
            <Text fontSize='xs' color='fg.muted' mt={1}>
              <WardenSeen warden={w} />
            </Text>
          </RouterLink>
        </Box>
      </Box>
    ))}
  </Grid>
)
