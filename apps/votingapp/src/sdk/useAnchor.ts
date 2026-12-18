import { useHub } from '@vocdoni/wardens-ui'
import { useEffect } from 'react'
import type { Anchor } from '~sdk/signers'

/** The trusted-wardens list signed calls are checked against, once it is read; `missing` when there is none. */
export const useAnchor = (): { anchor: Anchor | undefined; status: 'ready' | 'loading' | 'missing' } => {
  const { trust } = useHub()
  // The list's fingerprint is computed on demand; asking for it is what makes the anchor ready.
  const { resolved, needFingerprint } = trust
  useEffect(() => needFingerprint(), [needFingerprint])
  if (resolved.status === 'ready') return { anchor: resolved, status: 'ready' }
  return { anchor: undefined, status: resolved.status === 'loading' ? 'loading' : 'missing' }
}
