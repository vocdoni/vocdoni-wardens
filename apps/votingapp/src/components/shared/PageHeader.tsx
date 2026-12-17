import { Box, Flex, Heading } from '@chakra-ui/react'
import type { ReactNode } from 'react'

interface Props {
  title: ReactNode
  subtitle?: ReactNode
  /** Tags beside the title: state, mode. */
  badges?: ReactNode
  breadcrumb?: ReactNode
  actions?: ReactNode
}

/**
 * The universal page-header pattern: 24px heading at weight 400 in a flex row,
 * immediately followed by a muted subheading.
 */
export const PageHeader = ({ title, subtitle, badges, breadcrumb, actions }: Props) => (
  <Box mb={6}>
    {breadcrumb && <Box mb={2}>{breadcrumb}</Box>}
    <Flex justify='space-between' align='flex-start' gap={4} wrap='wrap'>
      <Box minW={0} flex='1'>
        {/* `anywhere`, not the inherited `break-word`: the title is an anonymous flex item, and only
            `anywhere` lowers its min-content width, so a long single-word title can't widen the page. */}
        <Heading size='2xl' display='flex' gap={3} alignItems='center' flexWrap='wrap' overflowWrap='anywhere'>
          {title}
          {badges && (
            <Flex as='span' gap={2} align='center' wrap='wrap' fontFamily='body'>
              {badges}
            </Flex>
          )}
        </Heading>
        {subtitle && (
          // A div, not a paragraph: subtitles hold identifiers with copy buttons.
          <Box mt={2} fontSize='md' color='texts.subtle' display='flex' gap={2} alignItems='center' flexWrap='wrap'>
            {subtitle}
          </Box>
        )}
      </Box>
      {actions && (
        <Flex gap={2} align='center' wrap='wrap'>
          {actions}
        </Flex>
      )}
    </Flex>
  </Box>
)
