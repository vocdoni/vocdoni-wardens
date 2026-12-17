import { AppLayout as Layout, type NavEntry } from '@vocdoni/wardens-ui'
import { LuShieldCheck } from 'react-icons/lu'
import { GlobalSearch } from '~components/shared/GlobalSearch'

const links: NavEntry[] = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/elections', label: 'Elections' },
  { to: '/verify', label: 'Check a receipt' },
  { to: '/wardens', label: 'Wardens' },
]

export const AppLayout = () => (
  <Layout
    name='explorer'
    icon={<LuShieldCheck />}
    links={links}
    search={<GlobalSearch />}
    about={
      'A read-only explorer for a wardens hub. Pages show what the hub reports; the verifier re-checks it in ' +
      'your browser against the wardens you trust.'
    }
    note='For an independent check, host this explorer yourself or run wardens-cli verify.'
  />
)
