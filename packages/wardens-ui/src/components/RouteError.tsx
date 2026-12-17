import { Button, Flex } from '@chakra-ui/react'
import { WardensError } from '@vocdoni/wardens-sdk'
import { LuTriangleAlert } from 'react-icons/lu'
import { useNavigate, useRouteError } from 'react-router'
import { EmptyState } from './shared/EmptyState'
import { hubHost } from '../config/hubs'
import { useHub } from '../contexts/HubContext'

/**
 * Shown in place of a page that threw, inside the layout, so the hub menu stays reachable. Only
 * the error's code is shown: a hub's answer can end up in an error's text.
 */
export const RouteError = ({ homeLabel }: { homeLabel: string }) => {
  const error = useRouteError()
  const { app, hubUrl, custom, resetHubUrl } = useHub()
  const navigate = useNavigate()
  const code = error instanceof WardensError ? error.code : undefined

  return (
    <EmptyState
      icon={LuTriangleAlert}
      title='This page could not be shown'
      hint={
        `The hub at ${hubHost(hubUrl)} may have answered with something this ${app.noun} does not understand. ` +
        'Switch hub in the header, or reset it to the default.' +
        (code ? ` (${code})` : '')
      }
      data-testid='route-error'
    >
      <Flex gap={2} mt={2} wrap='wrap' justify='center'>
        {custom && (
          <Button size='sm' onClick={() => (resetHubUrl(), navigate('/'))}>
            Reset hub to default
          </Button>
        )}
        <Button size='sm' variant='outline' onClick={() => navigate('/')}>
          {homeLabel}
        </Button>
      </Flex>
    </EmptyState>
  )
}
