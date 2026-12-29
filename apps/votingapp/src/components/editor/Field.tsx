import { Box, Text } from '@chakra-ui/react'
import type { ReactNode } from 'react'

interface Props {
  label: string
  /** The id of the control, so a click on the label focuses it. */
  htmlFor?: string
  hint?: ReactNode
  children: ReactNode
}

/** A form control under its label, with an optional line of help below. */
export const Field = ({ label, htmlFor, hint, children }: Props) => (
  <Box>
    <Text as='label' {...{ htmlFor }} fontSize='sm' fontWeight='medium' display='block' mb={1.5}>
      {label}
    </Text>
    {children}
    {hint && (
      <Text fontSize='xs' color='fg.muted' mt={1.5}>
        {hint}
      </Text>
    )}
  </Box>
)
