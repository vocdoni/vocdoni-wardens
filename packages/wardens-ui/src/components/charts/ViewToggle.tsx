import { Button, Group } from '@chakra-ui/react'
import { LuChartNoAxesColumn, LuTable } from 'react-icons/lu'

export type ChartView = 'chart' | 'table'

interface Props {
  view: ChartView
  onChange: (view: ChartView) => void
  /** What the toggle switches, for screen readers: "Results", "Activity". */
  label: string
  testId?: string
}

/** Switches a chart between its drawing and the same numbers as a table. */
export const ViewToggle = ({ view, onChange, label, testId = 'view-toggle' }: Props) => (
  <Group attached role='group' aria-label={`${label} view`} data-testid={testId}>
    <Button
      size='xs'
      variant={view === 'chart' ? 'subtle' : 'outline'}
      aria-pressed={view === 'chart'}
      onClick={() => onChange('chart')}
      data-testid={`${testId}-chart`}
    >
      <LuChartNoAxesColumn aria-hidden /> Chart
    </Button>
    <Button
      size='xs'
      variant={view === 'table' ? 'subtle' : 'outline'}
      aria-pressed={view === 'table'}
      onClick={() => onChange('table')}
      data-testid={`${testId}-table`}
    >
      <LuTable aria-hidden /> Table
    </Button>
  </Group>
)
