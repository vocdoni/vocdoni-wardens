import { Button } from '@chakra-ui/react'
import { AppLayout as Layout, type NavEntry } from '@vocdoni/wardens-ui'
import { LuExternalLink, LuVote } from 'react-icons/lu'
import { readExplorerUrl } from '~config/explorer'

const links: NavEntry[] = [
  { to: '/', label: 'My elections', end: true },
  { to: '/new', label: 'New election' },
]

const ExplorerLink = () => (
  <Button asChild variant='navbar' size='sm'>
    <a href={readExplorerUrl()} target='_blank' rel='noreferrer'>
      Explorer <LuExternalLink />
    </a>
  </Button>
)

export const AppLayout = () => (
  <Layout
    name='voting'
    icon={<LuVote />}
    links={links}
    navExtra={<ExplorerLink />}
    about={
      'A demo for a wardens test network. It creates stock elections with throwaway keys and casts ballots ' +
      'from this browser, so the explorer has something to show.'
    }
    note='Keys are kept in this browser’s storage. Never use this app for a real election.'
  />
)
