import { Box, Button, Flex, IconButton, Image, Link, Text } from '@chakra-ui/react'
import { useEffect, useState } from 'react'
import { LuExternalLink, LuMenu, LuVote } from 'react-icons/lu'
import { Outlet, Link as RouterLink, useLocation } from 'react-router'
import { HubMenu } from '~components/hub/HubMenu'
import { ColorModeToggle } from '~components/ui/ColorModeToggle'
import { readExplorerUrl } from '~config/explorer'

interface NavEntry {
  to: string
  label: string
  /** Match `to` exactly: for `/`, which every other path starts with. */
  end?: boolean
}

const links: NavEntry[] = [
  { to: '/', label: 'My elections', end: true },
  { to: '/new', label: 'New election' },
]

const NavItem = ({ to, label, end }: NavEntry) => {
  const { pathname } = useLocation()
  const active = end ? pathname === to : pathname === to || pathname.startsWith(`${to}/`)
  return (
    <Button asChild variant='navbar' size='sm'>
      <RouterLink to={to} aria-current={active ? 'page' : undefined}>
        {label}
      </RouterLink>
    </Button>
  )
}

const Wordmark = () => (
  <Link asChild variant='unstyled' flexShrink={0}>
    <RouterLink to='/' aria-label='Wardens voting, home'>
      <Flex align='center' gap={2}>
        <Box color='primary' fontSize='22px' lineHeight={1} aria-hidden>
          <LuVote />
        </Box>
        <Text fontFamily='heading' fontSize={{ base: 'lg', md: 'xl' }} lineHeight={1} whiteSpace='nowrap'>
          Wardens{' '}
          <Text as='span' color='fg.muted'>
            voting
          </Text>
        </Text>
      </Flex>
    </RouterLink>
  </Link>
)

const ExplorerLink = () => (
  <Button asChild variant='navbar' size='sm'>
    <a href={readExplorerUrl()} target='_blank' rel='noreferrer'>
      Explorer <LuExternalLink />
    </a>
  </Button>
)

export const AppLayout = () => {
  const [open, setOpen] = useState(false)
  const { pathname } = useLocation()
  useEffect(() => setOpen(false), [pathname])

  return (
    <Flex position='relative' direction='column' minH='100dvh' bg='bg'>
      <Box
        as='header'
        position='sticky'
        top={0}
        w='full'
        zIndex={30}
        bg='bg/75'
        backdropFilter='blur(14px)'
        borderBottom='1px solid'
        borderColor='border'
      >
        <Box maxW='navbar' mx='auto' px={{ base: 3, md: 6, xl: 10 }} py={3}>
          <Flex align='center' justify='space-between' gap={3}>
            <Wordmark />

            <Flex as='nav' aria-label='Main' align='center' gap={1} minW={0} display={{ base: 'none', md: 'flex' }}>
              {links.map((link) => (
                <NavItem key={link.to} {...link} />
              ))}
              <ExplorerLink />
            </Flex>

            <Flex align='center' gap={2} minW={0}>
              {/* The hub menu stays in the bar at every width: which hub receives the votes is never hidden. */}
              <HubMenu />
              <ColorModeToggle />
              <IconButton
                variant='subtle'
                colorPalette='gray'
                size='sm'
                aria-label='Toggle navigation'
                aria-expanded={open}
                display={{ base: 'flex', md: 'none' }}
                onClick={() => setOpen((v) => !v)}
              >
                <LuMenu />
              </IconButton>
            </Flex>
          </Flex>

          <Flex as='nav' aria-label='Main, compact' direction='column' gap={1} mt={3} display={{ base: open ? 'flex' : 'none', md: 'none' }}>
            {links.map((link) => (
              <NavItem key={link.to} {...link} />
            ))}
            <ExplorerLink />
          </Flex>
        </Box>
      </Box>

      <Box
        as='main'
        flexGrow={1}
        w='full'
        maxW='contents'
        mx='auto'
        mt={{ base: 4, lg: 6, xl: 10 }}
        mb={{ base: 16, lg: 24 }}
        px={{ base: '12px', sm: '20px', md: '48px', xl: '80px' }}
      >
        <Outlet />
      </Box>

      <Box as='footer' w='full' bg='bg.muted' borderTop='1px solid' borderColor='border'>
        <Box maxW='navbar' mx='auto' px={{ base: 4, md: 6, xl: 10 }}>
          <Flex
            direction={{ base: 'column', md: 'row' }}
            align={{ base: 'flex-start', md: 'center' }}
            justify='space-between'
            gap={{ base: 4, md: 8 }}
            pt='28px'
            pb='20px'
          >
            <Flex align='center' gap={4} minW={0}>
              <Link href='https://vocdoni.io' target='_blank' rel='noreferrer' variant='unstyled' flexShrink={0}>
                <Image src='/images/logo-classic.svg' alt='Vocdoni' h='24px' w='auto' _dark={{ filter: 'invert(1)' }} />
              </Link>
              <Text fontSize='sm' lineHeight={1.7} color='texts.subtle' maxW='640px'>
                A demo for a wardens test network. It creates stock elections with throwaway keys and casts ballots
                from this browser, so the explorer has something to show.
              </Text>
            </Flex>
            <Link variant='footer' fontSize='sm' fontWeight='bold' flexShrink={0} href='https://vocdoni.io' target='_blank' rel='noreferrer'>
              vocdoni.io
            </Link>
          </Flex>
          <Flex borderTop='1px solid' borderTopColor='border' py='14px'>
            <Text fontSize='xs' color='texts.subtle'>
              Keys are kept in this browser’s storage. Never use this app for a real election.
            </Text>
          </Flex>
        </Box>
      </Box>
    </Flex>
  )
}
