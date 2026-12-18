import { ReceiptError, decodeReceiptCode, isId, isReceiptCode, normalizeId, parseReceipt } from '@vocdoni/wardens-sdk'
import { useCallback, useEffect, useRef, useState } from 'react'
import { verifierRuntime } from '~verify/runtime'

/** The ballot being checked. A code or a receipt file also pins the settings the voter saw. */
export interface Target {
  electionId: string
  pkgDigest: string
  code?: string
  paramsHex?: string
}

/** `#<electionId>/<pkgDigest>`, the link form older receipts used. */
export const parseReceiptFragment = (hash: string): Target | undefined => {
  const [electionId, pkgDigest, ...rest] = hash.replace(/^#/, '').split('/')
  if (rest.length > 0 || !electionId || !pkgDigest || !isId(electionId) || !isId(pkgDigest)) return undefined
  return { electionId: normalizeId(electionId), pkgDigest: normalizeId(pkgDigest) }
}

/**
 * Reads what a voter pasted: a 130-character code, the two ids of an old link, or a receipt file.
 * Codes and files are decoded in WASM, as strictly as the command-line tool does.
 */
export const readTarget = async (input: string): Promise<Target> => {
  const text = input.trim().replace(/^#/, '')
  // Widened first: the guard would otherwise narrow the text away for the other forms.
  if (isReceiptCode(text as unknown)) {
    const { electionId, pkgDigest } = await decodeReceiptCode(text, { runtime: verifierRuntime() })
    return { electionId, pkgDigest, code: text }
  }
  const ids = parseReceiptFragment(text)
  if (ids) return ids
  if (text.startsWith('{')) return parseReceipt(text, { runtime: verifierRuntime() })
  throw new ReceiptError('this is not a verification code')
}

export const NOT_A_CODE =
  'That is not a verification code. A code is 130 characters long: letters, digits, “-” and “_”. Copy it again from where you saved it.'

/** What the address holds for a ballot: its code, or the two ids where there is none. */
export const fragmentOf = (t: Target) => t.code ?? `${t.electionId}/${t.pkgDigest}`

/**
 * The ballot the verify page answers for. It follows the box and the address fragment, whichever
 * changed last: a new code replaces the ballot in hand, and one that cannot be read leaves none,
 * so the page never shows one ballot's answer under another's code.
 */
export const useReceiptTarget = (hash: string, writeFragment: (fragment: string) => void, read = readTarget) => {
  const [target, setTarget] = useState<Target>()
  const [draft, setDraft] = useState('')
  const [error, setError] = useState<string>()
  // What the box held when the ballot in hand was looked up.
  const [asked, setAsked] = useState('')
  // The fragment of the ballot in hand, set before the address is written so that write is not followed.
  const shown = useRef<string>()
  const turn = useRef(0)

  const check = useCallback(
    async (input: string, fromLink = false) => {
      const mine = ++turn.current
      try {
        const next = await read(input)
        // A later paste or link overtook this one.
        if (mine !== turn.current) return
        const fragment = fragmentOf(next)
        shown.current = fragment
        setError(undefined)
        setTarget(next)
        setAsked(input.trim())
        // The fragment is the one part of the address no server is sent.
        if (!fromLink) writeFragment(fragment)
      } catch (err) {
        if (mine !== turn.current) return
        shown.current = undefined
        setTarget(undefined)
        setError(err instanceof ReceiptError && input.trim().startsWith('{') ? `${err.message}.` : NOT_A_CODE)
      }
    },
    [read, writeFragment]
  )

  // A link opened over this page changes only the fragment: the box and the answer follow it.
  useEffect(() => {
    const fragment = hash.replace(/^#/, '')
    if (!fragment || fragment === shown.current) return
    setDraft(fragment)
    void check(fragment, true)
  }, [hash, check])

  /** The box no longer holds what the answer on the page is for. */
  const edited = Boolean(target) && draft.trim() !== asked
  return { target, draft, setDraft, error, setError, check, edited }
}
