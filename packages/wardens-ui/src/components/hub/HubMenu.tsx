import { Box, Button, Flex, Input, Popover, Portal, Separator, Stack, Text } from '@chakra-ui/react'
import { useEffect, useState } from 'react'
import { LuCheck, LuChevronDown, LuServer } from 'react-icons/lu'
import { describeError } from '../../api/errors'
import { useInfo } from '../../api/hooks'
import { TrustListEditor } from './TrustListEditor'
import { hubHost } from '../../config/hubs'
import { useHub } from '../../contexts/HubContext'

const StatusDot = ({ state }: { state: 'ok' | 'down' | 'loading' }) => (
  <Box
    boxSize='8px'
    borderRadius='full'
    flexShrink={0}
    bg={state === 'ok' ? 'green.solid' : state === 'down' ? 'red.solid' : 'fg.subtle'}
    aria-hidden
  />
)

/**
 * The header's hub control: which hub is being read, switching to a preset or any URL, and the
 * trusted-wardens list of that hub. The hub URL is never taken from the page address.
 */
export const HubMenu = () => {
  const { app, hubUrl, preset, hubs, custom, setHubUrl, resetHubUrl } = useHub()
  const info = useInfo()
  const [value, setValue] = useState(hubUrl)
  const [error, setError] = useState<string>()
  useEffect(() => {
    setValue(hubUrl)
    setError(undefined)
  }, [hubUrl])

  const state = info.isSuccess ? 'ok' : info.isError ? 'down' : 'loading'
  const name = preset?.name ?? hubHost(hubUrl)

  const connect = (url: string) => {
    try {
      setHubUrl(url)
      setError(undefined)
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <Popover.Root positioning={{ placement: 'bottom-end' }} lazyMount>
      <Popover.Trigger asChild>
        <Button variant='subtle' colorPalette='gray' size='sm' aria-label={`Hub settings, current hub ${name}`} maxW='220px'>
          <LuServer />
          <Text as='span' display={{ base: 'none', sm: 'inline' }} truncate>
            {name}
          </Text>
          <StatusDot state={state} />
          <LuChevronDown />
        </Button>
      </Popover.Trigger>
      <Portal>
        <Popover.Positioner>
          <Popover.Content width={{ base: 'calc(100vw - 24px)', sm: '420px' }} maxH='80dvh' overflowY='auto'>
            <Popover.Body p={4}>
              <Stack gap={4}>
                <Box>
                  <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide'>
                    Hub
                  </Text>
                  <Flex align='center' gap={2} mt={1}>
                    <StatusDot state={state} />
                    <Text fontSize='sm' fontWeight='bold' overflowWrap='anywhere' data-testid='current-hub'>
                      {hubUrl}
                    </Text>
                  </Flex>
                  <Text fontSize='xs' color={info.isError ? 'red.fg' : 'fg.muted'} mt={1}>
                    {info.isSuccess
                      ? `${info.data.verified ? 'Verified hub' : 'Stock hub'} · ${info.data.wardensConnected} of ${info.data.wardens} wardens connected`
                      : info.isError
                        ? describeError(info.error, hubUrl, app.noun).detail
                        : 'Connecting…'}
                  </Text>
                </Box>

                {hubs.length > 0 && (
                  <Stack gap={1} role='group' aria-label='Preset hubs'>
                    {hubs.map((hub) => (
                      <Button
                        key={hub.url}
                        variant={hub.url === hubUrl ? 'subtle' : 'ghost'}
                        size='sm'
                        justifyContent='space-between'
                        onClick={() => connect(hub.url)}
                        aria-pressed={hub.url === hubUrl}
                      >
                        <Text as='span' truncate>
                          {hub.name}
                          <Text as='span' color='fg.muted' fontWeight='normal'>
                            {' · '}
                            {hubHost(hub.url)}
                          </Text>
                        </Text>
                        {hub.url === hubUrl && <LuCheck />}
                      </Button>
                    ))}
                  </Stack>
                )}

                <Stack gap={2}>
                  <Flex gap={2}>
                    <Input
                      size='sm'
                      value={value}
                      aria-label='Hub URL'
                      placeholder='http://localhost:8700'
                      onChange={(e) => setValue(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') connect(value)
                      }}
                    />
                    <Button size='sm' onClick={() => connect(value)} disabled={!value.trim() || value.trim() === hubUrl}>
                      Connect
                    </Button>
                  </Flex>
                  {error && (
                    <Text fontSize='xs' color='red.fg' role='alert'>
                      {error}
                    </Text>
                  )}
                  <Flex justify='space-between' align='center' gap={2}>
                    <Text fontSize='xs' color='fg.muted'>
                      Your choice is stored in this browser only.
                    </Text>
                    {custom && (
                      <Button size='xs' variant='ghost' onClick={resetHubUrl}>
                        Reset to default
                      </Button>
                    )}
                  </Flex>
                </Stack>

                <Separator />

                <Box>
                  <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={2}>
                    Trusted wardens for this hub
                  </Text>
                  <TrustListEditor />
                </Box>
              </Stack>
            </Popover.Body>
          </Popover.Content>
        </Popover.Positioner>
      </Portal>
    </Popover.Root>
  )
}
