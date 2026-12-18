import { Notice } from '@vocdoni/wardens-ui'
import { TEXT } from '~election/present'

/** Shown when a link's `?hub=` is not a hub this site is set up for. The page keeps its own hub. */
export const HubParamNotice = () => (
  <Notice status='warning' title={TEXT.foreignHub}>
    The link asked for another hub. For your safety this page keeps showing the hub named in the header, so what you
    see may not be what the sender meant.
  </Notice>
)
