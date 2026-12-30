import { Box, Popover, Portal, Text, chakra, type BoxProps } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import { GLOSSARY, glossaryTerms, type GlossaryId } from './glossary'

export interface TermProps {
  id: GlossaryId
  /** The words to underline. Defaults to the term itself. */
  children?: ReactNode
}

/** A word with a dotted underline that opens its plain-language definition on click or Enter. */
export const Term = ({ id, children }: TermProps) => {
  const entry = GLOSSARY[id]
  return (
    <Popover.Root lazyMount unmountOnExit positioning={{ placement: 'top' }}>
      <Popover.Trigger asChild>
        {/* A real button, so the keyboard and screen readers reach it inside running text. */}
        <chakra.button
          type='button'
          data-glossary={id}
          display='inline'
          p={0}
          bg='transparent'
          color='inherit'
          font='inherit'
          textAlign='inherit'
          cursor='help'
          textDecoration='underline dotted'
          textDecorationThickness='1.5px'
          textUnderlineOffset='0.2em'
          borderRadius='xxs'
          _hover={{ textDecorationStyle: 'solid' }}
          _focusVisible={{ outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' }}
        >
          {children ?? entry.term}
        </chakra.button>
      </Popover.Trigger>
      <Portal>
        <Popover.Positioner>
          <Popover.Content width={{ base: 'calc(100vw - 32px)', sm: '320px' }} data-testid='glossary-popover'>
            <Popover.Arrow />
            <Popover.Body p={3}>
              <Popover.Title fontWeight='bold' fontSize='sm'>
                {entry.term}
              </Popover.Title>
              <Popover.Description fontSize='sm' color='fg.muted' mt={1}>
                {entry.definition}
              </Popover.Description>
            </Popover.Body>
          </Popover.Content>
        </Popover.Positioner>
      </Portal>
    </Popover.Root>
  )
}

/** Every glossary entry as a definition list. Each entry has the anchor `glossary-<id>`. */
export const GlossaryList = (props: BoxProps) => (
  <Box as='dl' display='grid' gap={4} m={0} data-testid='glossary-list' {...props}>
    {glossaryTerms.map((entry) => (
      <Box key={entry.id} id={`glossary-${entry.id}`} data-glossary-entry={entry.id}>
        <Text as='dt' fontWeight='bold' fontSize='sm'>
          {entry.term}
        </Text>
        <Text as='dd' fontSize='sm' color='fg.muted' m={0} mt={0.5}>
          {entry.definition}
        </Text>
      </Box>
    ))}
  </Box>
)
