import { Alert, Box, Button, Text } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import { describeError } from '../../api/errors'
import { useHub } from '../../contexts/HubContext'

interface NoticeProps {
  status?: 'info' | 'warning' | 'error' | 'success' | 'neutral'
  title?: ReactNode
  children?: ReactNode
  action?: ReactNode
}

/** An inline callout. `role` follows the status so screen readers announce errors. */
export const Notice = ({ status = 'info', title, children, action }: NoticeProps) => (
  <Alert.Root status={status} variant='subtle' borderRadius='md' role={status === 'error' ? 'alert' : 'status'}>
    <Alert.Indicator />
    <Alert.Content>
      {title && <Alert.Title>{title}</Alert.Title>}
      {children && <Alert.Description>{children}</Alert.Description>}
    </Alert.Content>
    {action}
  </Alert.Root>
)

/** A failed query, in the reader's terms, with a retry. */
export const QueryError = ({ error, onRetry }: { error: unknown; onRetry?: () => void }) => {
  const { app, hubUrl } = useHub()
  const view = describeError(error, hubUrl, app.noun)
  return (
    <Notice
      status='error'
      title={view.title}
      action={
        onRetry && (
          <Button size='xs' variant='outline' onClick={onRetry} flexShrink={0}>
            Retry
          </Button>
        )
      }
    >
      <Text overflowWrap='anywhere'>{view.detail}</Text>
      {view.hint && <Text mt={1}>{view.hint}</Text>}
      {view.hubProblem && <Text mt={1}>Pick another hub from the hub menu in the header.</Text>}
    </Notice>
  )
}

/** Marks browse data as the hub's own account, as opposed to a verifier's finding. */
export const HubReported = ({ children }: { children?: ReactNode }) => (
  <Box
    as='span'
    display='inline-flex'
    alignItems='center'
    gap={1}
    fontSize='xs'
    color='fg.muted'
    border='1px dashed'
    borderColor='border.emphasized'
    borderRadius='full'
    px={2}
    py={0.5}
    whiteSpace='nowrap'
    title='Shown as the hub reports it. Only the verifier checks it.'
  >
    {children ?? 'Reported by the hub'}
  </Box>
)
