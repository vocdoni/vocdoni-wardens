import { Box, Button, Flex, IconButton, Image, Link, Text } from '@chakra-ui/react'
import { useEffect, useState } from 'react'
import { LuMenu, LuShieldCheck } from 'react-icons/lu'
import { Outlet, Link as RouterLink, useLocation } from 'react-router'
import { HubMenu } from '~components/hub/HubMenu'
import { GlobalSearch } from '~components/shared/GlobalSearch'
import { ColorModeToggle } from '~components/ui/ColorModeToggle'

interface NavEntry {
  to: string
  label: string
  /** Match `to` exactly: for `/`, which every other path starts with. */
  end?: boolean
}

const links: NavEntry[] = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/elections', label: 'Elections' },
  { to: '/verify', label: 'Check a receipt' },
  { to: '/wardens', label: 'Wardens' },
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
    <RouterLink to='/' aria-label='Wardens explorer, home'>
      <Flex align='center' gap={2}>
        <Box color='primary' fontSize='22px' lineHeight={1} aria-hidden>
          <LuShieldCheck />
        </Box>
        <Text fontFamily='heading' fontSize={{ base: 'lg', md: 'xl' }} lineHeight={1} whiteSpace='nowrap'>
          Wardens{' '}
          <Text as='span' color='fg.muted'>
            explorer
          </Text>
        </Text>
      </Flex>
    </RouterLink>
  </Link>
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

            <Flex as='nav' aria-label='Main' align='center' gap={1} minW={0} display={{ base: 'none', lg: 'flex' }}>
              {links.map((link) => (
                <NavItem key={link.to} {...link} />
              ))}
            </Flex>

            <Flex align='center' gap={2} minW={0}>
              <Box display={{ base: 'none', xl: 'block' }}>
                <GlobalSearch />
              </Box>
              {/* The hub menu stays in the bar at every width: which hub is being read is never hidden. */}
              <HubMenu />
              <ColorModeToggle />
              <IconButton
                variant='subtle'
                colorPalette='gray'
                size='sm'
                aria-label='Toggle navigation'
                aria-expanded={open}
                display={{ base: 'flex', xl: 'none' }}
                onClick={() => setOpen((v) => !v)}
              >
                <LuMenu />
              </IconButton>
            </Flex>
          </Flex>

          <Flex direction='column' gap={2} mt={3} display={{ base: open ? 'flex' : 'none', xl: 'none' }}>
            <GlobalSearch />
            <Flex as='nav' aria-label='Main, compact' direction='column' gap={1} display={{ base: 'flex', lg: 'none' }}>
              {links.map((link) => (
                <NavItem key={link.to} {...link} />
              ))}
            </Flex>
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
                A read-only explorer for a wardens hub. Pages show what the hub reports; the verifier re-checks it in
                your browser against the wardens you trust.
              </Text>
            </Flex>
            <Link variant='footer' fontSize='sm' fontWeight='bold' flexShrink={0} href='https://vocdoni.io' target='_blank' rel='noreferrer'>
              vocdoni.io
            </Link>
          </Flex>
          <Flex borderTop='1px solid' borderTopColor='border' py='14px'>
            <Text fontSize='xs' color='texts.subtle'>
              For an independent check, host this explorer yourself or run wardens-cli verify.
            </Text>
          </Flex>
        </Box>
      </Box>
    </Flex>
  )
}
