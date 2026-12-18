import { Button } from '@chakra-ui/react'
import { AppLayout as Layout, type NavEntry } from '@vocdoni/wardens-ui'
import { LuExternalLink, LuVote } from 'react-icons/lu'
import { readExplorerUrl } from '~config/explorer'

const links: NavEntry[] = [
  { to: '/', label: 'My votes', end: true },
  { to: '/new', label: 'New vote' },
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
      'A voting app for a wardens test network: write a vote, share it by link or e-mail, and let the explorer ' +
      'show how it was counted.'
    }
    note='Keys are kept in this browser’s storage. Never use this app for a real election.'
  />
)
