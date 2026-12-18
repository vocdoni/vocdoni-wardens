import { Box, Flex, Link, Text } from '@chakra-ui/react'
import { ColorModeToggle } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import { LuVote } from 'react-icons/lu'
import { explorerLinks, readExplorerUrl } from '~config/explorer'

interface Props {
  children: ReactNode
}

/**
 * The voter page's frame: a quiet top bar, one narrow column and a credit line. It has no
 * navigation: a voter came for one vote.
 */
export const VoterShell = ({ children }: Props) => (
  <Flex direction='column' minH='100dvh' bg='bg.panel' color='fg' data-testid='voter-shell'>
    <Flex
      as='header'
      align='center'
      gap={2}
      h={{ base: 14, lg: 16 }}
      px={{ base: 5, lg: 8 }}
      borderBottom='1px solid'
      borderColor='border.muted'
      flexShrink={0}
    >
      <Box color='primary' fontSize='22px' lineHeight={1} aria-hidden>
        <LuVote />
      </Box>
      <Text fontFamily='heading' fontSize='lg' lineHeight={1}>
        Wardens{' '}
        <Text as='span' color='fg.muted'>
          voting
        </Text>
      </Text>
      <Box ms='auto'>
        <ColorModeToggle />
      </Box>
    </Flex>

    <Box
      as='main'
      flex='1'
      w='full'
      maxW='640px'
      mx='auto'
      px={{ base: 5, md: 0 }}
      pt={{ base: 6, md: 12 }}
      pb={{ base: 8, md: 12 }}
    >
      {children}
    </Box>

    <Flex
      as='footer'
      justify='center'
      align='center'
      wrap='wrap'
      columnGap={3}
      minH={12}
      px={5}
      py={3}
      fontSize='xs'
      color='fg.subtle'
      textAlign='center'
    >
      <Text>Your ballot is sealed on this device. Independent guardians, the wardens, count it; nobody can open a single ballot.</Text>
      <Link href={explorerLinks(readExplorerUrl()).howItWorks} target='_blank' rel='noreferrer' color='fg.muted' textDecoration='underline'>
        How it works
      </Link>
    </Flex>
  </Flex>
)

/**
 * The page's main action: a bar that stays at the bottom of a phone's screen, a row in the flow from `md`.
 * The note explains why the action is disabled, or what it does.
 */
export const ActionBar = ({ children, note }: { children: ReactNode; note?: ReactNode }) => (
  <Box
    as='section'
    aria-label='Vote actions'
    // Sticky, not fixed: the bar stays in the flow, so the column never hides under it.
    position={{ base: 'sticky', md: 'static' }}
    bottom={0}
    zIndex={20}
    mt={8}
    mx={{ base: -5, md: 0 }}
    px={{ base: 5, md: 0 }}
    pt={{ base: 3, md: 0 }}
    pb={{ base: 'calc(12px + env(safe-area-inset-bottom))', md: 0 }}
    bg={{ base: 'bg.panel', md: 'transparent' }}
    borderTop={{ base: '1px solid', md: 'none' }}
    borderColor='border'
  >
    {note && (
      <Box fontSize='sm' color='fg.muted' mb={2} minH='20px' role='status' data-testid='action-note'>
        {note}
      </Box>
    )}
    <Flex gap={3} direction={{ base: 'column', md: 'row' }} align={{ md: 'center' }}>
      {children}
    </Flex>
  </Box>
)
