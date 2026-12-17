import { Box, Button, Flex, Stack, Text, Textarea } from '@chakra-ui/react'
import { useEffect, useRef, useState } from 'react'
import { LuClipboardPaste, LuTrash2, LuUpload } from 'react-icons/lu'
import { useHub } from '../../contexts/HubContext'
import { hubHost } from '../../config/hubs'
import { plural } from '../../utils/format'

const MAX_LIST_BYTES = 256 * 1024

/** The anchor a check would use now: its source, size and SHA-256, or why there is none. */
export const TrustSummary = () => {
  const { trust } = useHub()
  const { resolved, needFingerprint } = trust
  useEffect(needFingerprint, [needFingerprint])

  if (resolved.status === 'ready') {
    return (
      <Box data-testid='trust-summary' data-trust-status='ready' data-trust-source={resolved.source}>
        <Text fontSize='sm' fontWeight='bold'>
          {resolved.source === 'user' ? 'Your trusted list' : 'Operator’s trusted list'}
          <Text as='span' fontWeight='normal' color='fg.muted'>
            {' · '}
            {plural(resolved.wardens, 'warden')}
          </Text>
        </Text>
        <Text fontSize='xs' color='fg.muted' overflowWrap='anywhere'>
          {resolved.provenance}
        </Text>
        <Text fontSize='xs' color='fg.muted' mt={1}>
          SHA-256
        </Text>
        <Text fontFamily='mono' fontSize='xs' wordBreak='break-all' data-testid='trust-sha256'>
          {resolved.sha256}
        </Text>
      </Box>
    )
  }
  if (resolved.status === 'loading') {
    return (
      <Text fontSize='sm' color='fg.muted' data-testid='trust-summary' data-trust-status='loading' data-trust-source={resolved.source}>
        {resolved.source === 'user' ? 'Reading your trusted list…' : 'Loading the operator’s trusted list…'}
      </Text>
    )
  }
  if (resolved.status === 'error') {
    return (
      <Text fontSize='sm' color='red.fg' role='alert' data-testid='trust-summary' data-trust-status='error'>
        {resolved.message} No other list is used in its place.
      </Text>
    )
  }
  return (
    <Text fontSize='sm' color='fg.muted' data-testid='trust-summary' data-trust-status='none' data-trust-source='none'>
      No trusted-wardens list is selected for this hub. Without one, only a self-consistency check is possible.
    </Text>
  )
}

/**
 * Sets the trust anchor of the current hub: paste or upload a list, use the operator's, or none.
 * Lists are kept per hub, so switching hub never carries a list over.
 */
export const TrustListEditor = () => {
  const { hubUrl, preset, trust } = useHub()
  const [pasting, setPasting] = useState(false)
  const [draft, setDraft] = useState('')
  const [error, setError] = useState<string>()
  const file = useRef<HTMLInputElement>(null)

  const save = (text: string, origin: 'paste' | 'upload', fileName?: string) => {
    try {
      trust.saveUserList(text, origin, fileName)
      setError(undefined)
      setPasting(false)
      setDraft('')
    } catch (err) {
      // Nothing was stored: the previous selection stands and is still shown above.
      setError(`Not saved. ${(err as Error).message}.`)
    }
  }

  const upload = async (picked: File | undefined) => {
    if (!picked) return
    if (picked.size > MAX_LIST_BYTES) {
      setError('Not saved. The file is too large to be a trusted-wardens list.')
      return
    }
    save(await picked.text(), 'upload', picked.name)
  }

  return (
    <Stack gap={3}>
      <TrustSummary />

      <Flex gap={2} wrap='wrap'>
        <Button size='xs' variant='outline' onClick={() => setPasting((v) => !v)} aria-expanded={pasting}>
          <LuClipboardPaste /> Paste a list
        </Button>
        <Button size='xs' variant='outline' onClick={() => file.current?.click()}>
          <LuUpload /> Upload a file
        </Button>
        <input
          ref={file}
          type='file'
          accept='.txt,text/plain'
          hidden
          aria-label='Trusted wardens list file'
          onChange={(e) => {
            void upload(e.target.files?.[0])
            e.target.value = ''
          }}
        />
        {trust.stored?.user && trust.selection !== 'user' && (
          <Button size='xs' variant='outline' onClick={() => trust.select('user')}>
            Use my list
          </Button>
        )}
        {preset?.trustedListUrl && trust.selection !== 'config' && (
          <Button size='xs' variant='outline' onClick={() => trust.select('config')}>
            Use the operator’s list
          </Button>
        )}
        {trust.selection !== 'none' && (
          <Button size='xs' variant='ghost' onClick={() => trust.select('none')}>
            Use no list
          </Button>
        )}
        {trust.stored?.user && (
          <Button size='xs' variant='ghost' colorPalette='red' onClick={trust.removeUserList}>
            <LuTrash2 /> Remove my list
          </Button>
        )}
      </Flex>

      {pasting && (
        <Stack gap={2}>
          <Textarea
            aria-label='Trusted wardens list'
            placeholder={'<SLH-DSA public key, 64 hex characters> <display name>\none warden per line'}
            fontFamily='mono'
            fontSize='xs'
            rows={5}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
          />
          <Flex gap={2}>
            <Button size='xs' onClick={() => save(draft, 'paste')} disabled={!draft.trim()}>
              Save list
            </Button>
            <Button size='xs' variant='ghost' onClick={() => setPasting(false)}>
              Cancel
            </Button>
          </Flex>
        </Stack>
      )}

      {error && (
        <Text fontSize='sm' color='red.fg' role='alert'>
          {error}
        </Text>
      )}

      <Text fontSize='xs' color='fg.muted'>
        This list applies to {hubHost(hubUrl)} only and is stored in this browser. Get it from the election’s
        organizer or from the wardens, not from the hub you are checking: a check is as independent as its list.
      </Text>
    </Stack>
  )
}
