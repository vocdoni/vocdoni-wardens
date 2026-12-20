import { fireEvent, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { renderUi } from '../../test/render'
import { ActivityBars, niceMax } from './ActivityBars'
import { CommitteeGrid } from './CommitteeGrid'
import { Donut } from './Donut'
import { Gauge } from './Gauge'
import { HowItWorks, wrapText } from './HowItWorks'
import { percent, seriesColor } from './palette'
import { ResultBars } from './ResultBars'
import { Timeline } from './Timeline'

describe('palette helpers', () => {
  it('never shows a small share as zero, or a near-whole one as all', () => {
    expect(percent(1, 1000)).toBe('<1%')
    expect(percent(999, 1000)).toBe('>99%')
    expect(percent(1, 3)).toBe('33%')
    expect(percent(0, 0)).toBe('0%')
  })
  it('does not cycle colours past the eighth series', () => {
    expect(seriesColor(0)).toBe('s1')
    expect(seriesColor(8)).toBe('neutral')
  })
})

describe('Donut', () => {
  const segments = [
    { id: 'open', label: 'Voting open', value: 6 },
    { id: 'finished', label: 'Finished', value: 3 },
    { id: 'failed', label: 'Failed', value: 1, color: 'critical' as const },
    { id: 'none', label: 'Closing', value: 0 },
  ]
  it('shows the total and each part with its count and share', () => {
    renderUi(<Donut segments={segments} totalLabel='elections' />)
    expect(screen.getByTestId('donut-total').textContent).toBe('10')
    const rows = screen.getAllByTestId('donut-legend-item')
    expect(rows.map((r) => r.textContent)).toEqual(['Voting open660%', 'Finished330%', 'Failed110%', 'Closing00%'])
    // A part at zero draws no arc but stays in the legend.
    expect(screen.getAllByTestId('donut-arc')).toHaveLength(3)
    expect(screen.getByRole('img').getAttribute('aria-label')).toContain('10 elections')
  })
  it('draws an empty ring when there is nothing to count', () => {
    renderUi(<Donut segments={[]} totalLabel='elections' />)
    expect(screen.getByTestId('donut-total').textContent).toBe('0')
    expect(screen.queryAllByTestId('donut-arc')).toHaveLength(0)
  })
})

describe('Gauge', () => {
  it('shows the share, the label and the exact numbers', () => {
    renderUi(<Gauge value={1204} total={3000} label='Turnout' unit='voters' />)
    const meter = screen.getByRole('meter', { name: 'Turnout' })
    expect(meter.getAttribute('aria-valuenow')).toBe('1204')
    expect(meter.getAttribute('aria-valuetext')).toBe('40%, 1,204 of 3,000 voters')
    expect(screen.getByTestId('gauge-percent').textContent).toBe('40%')
    expect(screen.getByTestId('gauge-exact').textContent).toBe('1,204 of 3,000 voters')
  })
  it('says so when there is no whole to measure against', () => {
    renderUi(<Gauge value={12} total={0} label='Turnout' />)
    expect(screen.getByTestId('gauge-percent').textContent).toBe('No data')
    expect(screen.queryByTestId('gauge-exact')).toBeNull()
  })
})

describe('ResultBars', () => {
  const rows = [
    { id: 'a', label: 'Park', description: 'A new park by the river', value: 62, leader: true },
    { id: 'b', label: 'Library', value: 37 },
    { id: 'c', label: 'Blank', value: 1 },
  ]
  it('shows each row with its exact number, unit and share, and marks the leader', () => {
    renderUi(<ResultBars rows={rows} title='What should we build?' />)
    const shown = screen.getAllByTestId('result-bars-row')
    expect(shown).toHaveLength(3)
    expect(within(shown[0]).getByTestId('result-bars-value').textContent).toBe('62 votes')
    expect(within(shown[0]).getByTestId('result-bars-share').textContent).toBe('62%')
    expect(within(shown[0]).getByTestId('result-bars-leader').textContent).toBe('Most votes')
    expect(shown[0].textContent).toContain('A new park by the river')
    expect(within(shown[2]).getByTestId('result-bars-value').textContent).toBe('1 vote')
    expect(within(shown[1]).queryByTestId('result-bars-leader')).toBeNull()
  })
  it('hides shares for points', () => {
    renderUi(<ResultBars rows={rows} title='Rank them' unit={{ one: 'point', many: 'points' }} showShares={false} />)
    expect(screen.queryByTestId('result-bars-share')).toBeNull()
    expect(screen.getAllByTestId('result-bars-value')[0].textContent).toBe('62 points')
  })
  it('switches to a table with the same numbers', () => {
    renderUi(<ResultBars rows={rows} title='What should we build?' />)
    expect(screen.queryByTestId('result-bars-table')).toBeNull()
    fireEvent.click(screen.getByTestId('result-bars-toggle-table'))
    const table = screen.getByTestId('result-bars-table')
    expect(screen.getByTestId('result-bars').getAttribute('data-view')).toBe('table')
    expect(within(table).getAllByTestId('result-bars-value').map((c) => c.textContent)).toEqual(['62', '37', '1'])
    expect(within(table).getAllByTestId('result-bars-share').map((c) => c.textContent)).toEqual(['62%', '37%', '1%'])
    expect(within(table).getByTestId('result-bars-leader')).toBeTruthy()
    expect(screen.getByTestId('result-bars-toggle-table').getAttribute('aria-pressed')).toBe('true')
  })
  it('shows a row’s second count in words, in the chart and in the table, and names the rows', () => {
    const statements = [
      { id: '0', label: 'Approve the budget', value: 4, detail: '1 did not approve' },
      { id: '1', label: 'Renew the board', value: 0, detail: '5 did not approve' },
    ]
    renderUi(<ResultBars rows={statements} title='Proposals' unit={{ one: 'approved', many: 'approved' }} total={5} rowLabel='Statement' />)
    expect(screen.getAllByTestId('result-bars-value').map((v) => v.textContent)).toEqual(['4 approved', '0 approved'])
    expect(screen.getAllByTestId('result-bars-detail').map((v) => v.textContent)).toEqual(['1 did not approve', '5 did not approve'])
    fireEvent.click(screen.getByTestId('result-bars-toggle-table'))
    const table = screen.getByTestId('result-bars-table')
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Statement', 'approved', 'Share'])
    expect(within(table).getAllByTestId('result-bars-value').map((c) => c.textContent)).toEqual(['4', '0'])
    expect(within(table).getAllByTestId('result-bars-detail').map((c) => c.textContent)).toEqual(['1 did not approve', '5 did not approve'])
  })
  it('takes shares of the given whole', () => {
    renderUi(<ResultBars rows={rows} title='Pick any' total={200} />)
    expect(screen.getAllByTestId('result-bars-share')[0].textContent).toBe('31%')
  })
})

describe('ActivityBars', () => {
  const buckets = [
    { start: '2026-12-17T10:00:00Z', count: 4 },
    { start: '2026-12-17T11:00:00Z', count: 0 },
    { start: '2026-12-17T12:00:00Z', count: 1 },
  ]
  it('draws a bar per bucket with ballots and keeps a table for screen readers', () => {
    renderUi(<ActivityBars buckets={buckets} title='Ballots per hour' caption='As stated by voters’ devices' />)
    expect(screen.getAllByTestId('activity-bars-bar')).toHaveLength(2)
    expect(screen.getByTestId('activity-bars-caption').textContent).toBe('As stated by voters’ devices')
    const rows = within(screen.getByTestId('activity-bars-table')).getAllByRole('row')
    expect(rows.map((r) => r.textContent)).toEqual(['Timeballots', '17 Dec, 10:00 UTC4', '17 Dec, 11:00 UTC0', '17 Dec, 12:00 UTC1'])
  })
  it('shows a tooltip on hover and with the arrow keys', () => {
    renderUi(<ActivityBars buckets={buckets} title='Ballots per hour' />)
    expect(screen.queryByTestId('activity-bars-tooltip')).toBeNull()
    fireEvent.pointerEnter(screen.getAllByTestId('activity-bars-hit')[0])
    expect(screen.getByTestId('activity-bars-tooltip').textContent).toBe('4 ballots17 Dec, 10:00 UTC')
    const plot = screen.getByTestId('activity-bars-plot')
    fireEvent.keyDown(plot, { key: 'End' })
    expect(screen.getByTestId('activity-bars-tooltip').textContent).toBe('1 ballot17 Dec, 12:00 UTC')
    fireEvent.keyDown(plot, { key: 'ArrowLeft' })
    expect(screen.getByTestId('activity-bars-tooltip').textContent).toContain('0 ballots')
    fireEvent.keyDown(plot, { key: 'Escape' })
    expect(screen.queryByTestId('activity-bars-tooltip')).toBeNull()
  })
  it('switches to a visible table, and says when it is empty', () => {
    const view = renderUi(<ActivityBars buckets={buckets} title='Ballots per hour' />)
    fireEvent.click(screen.getByTestId('activity-bars-toggle-table'))
    expect(screen.queryByTestId('activity-bars-plot')).toBeNull()
    expect(screen.getByTestId('activity-bars-table')).toBeTruthy()
    view.unmount()
    renderUi(<ActivityBars buckets={[]} title='Ballots per hour' />)
    expect(screen.getByTestId('activity-bars-empty')).toBeTruthy()
  })
  it('rounds the axis top up to a clean number', () => {
    expect([0, 1, 4, 7, 12, 180, 1000].map(niceMax)).toEqual([1, 1, 5, 10, 20, 200, 1000])
  })
})

describe('Timeline', () => {
  const now = Date.parse('2026-12-17T12:00:00Z')
  it('lists dated steps with their state, relative and exact time', () => {
    renderUi(
      <Timeline
        now={now}
        label='Election timeline'
        steps={[
          { id: 'setup', title: 'Keys created', status: 'done', at: '2026-12-15T12:00:00Z' },
          { id: 'voting', title: 'Voting', status: 'current', at: '2026-12-17T09:00:00Z', description: 'Open now' },
          { id: 'tally', title: 'Counting', status: 'failed' },
          { id: 'end', title: 'Result', status: 'pending', at: '2026-12-17T15:00:00Z' },
        ]}
      />
    )
    const steps = screen.getAllByTestId('timeline-step')
    expect(steps.map((s) => s.getAttribute('data-status'))).toEqual(['done', 'current', 'failed', 'pending'])
    expect(steps[0].textContent).toContain('Keys created: Done')
    expect(steps[0].textContent).toContain('2 days ago · 15 Dec 2026, 12:00:00 UTC')
    expect(steps[1].getAttribute('aria-current')).toBe('step')
    expect(steps[1].textContent).toContain('Open now')
    expect(within(steps[2]).queryByTestId('timeline-time')).toBeNull()
    expect(steps[3].textContent).toContain('in 3 hours')
    expect(screen.getByRole('list', { name: 'Election timeline' })).toBeTruthy()
  })
})

describe('CommitteeGrid', () => {
  const members = [
    { id: 'w1', label: 'North', status: 'good' as const, statusLabel: 'Sum published', to: '/wardens/w1' },
    { id: 'w2', label: 'South', status: 'waiting' as const, statusLabel: 'Waiting', detail: '12 batches stored' },
    { id: 'w3', label: 'East', status: 'offline' as const, statusLabel: 'Offline' },
  ]
  it('shows a cell per warden with its state in words and how many open the total', () => {
    const onSelect = vi.fn()
    renderUi(<CommitteeGrid members={members} threshold={2} onSelect={onSelect} />)
    expect(screen.getByTestId('committee-grid-threshold').getAttribute('aria-label')).toBe('2 of 3')
    expect(screen.getByTestId('committee-grid-summary').textContent).toBe(
      'Any 2 of these 3 wardens together can open the totals. A smaller group cannot.'
    )
    const cells = screen.getAllByTestId('committee-grid-cell')
    expect(cells.map((c) => c.getAttribute('data-status'))).toEqual(['good', 'waiting', 'offline'])
    expect(cells[1].textContent).toBe('2SouthWaiting12 batches stored')
    expect(within(cells[0]).getByRole('link').getAttribute('href')).toBe('/wardens/w1')
    fireEvent.click(within(cells[1]).getByRole('button'))
    expect(onSelect).toHaveBeenCalledWith('w2')
  })
  it('renders plain cells without a link or a handler', () => {
    renderUi(<CommitteeGrid members={members.map((m) => ({ ...m, to: undefined }))} threshold={2} />)
    expect(screen.queryByRole('button')).toBeNull()
    expect(screen.queryByRole('link')).toBeNull()
  })
})

describe('HowItWorks', () => {
  it('names the four stages and the rule with the real numbers', () => {
    renderUi(<HowItWorks threshold={3} committee={5} />)
    const root = screen.getByTestId('how-it-works')
    expect([...root.querySelectorAll('[data-stage]')].map((g) => g.getAttribute('data-stage'))).toEqual([
      'voter',
      'hub',
      'wardens',
      'result',
    ])
    const label = screen.getByRole('img').getAttribute('aria-label') ?? ''
    expect(label).toContain('Any 3 of the 5 together open the totals, never a single ballot.')
    expect(label).toContain('Anyone can re-check it.')
    expect(root.textContent).toContain('sealed ballot')
  })
  it('falls back to the letters when the numbers are unknown', () => {
    renderUi(<HowItWorks />)
    expect(screen.getByRole('img').getAttribute('aria-label')).toContain('(θ of ν)')
  })
  it('wraps text at spaces', () => {
    expect(wrapText('one two three four', 9)).toEqual(['one two', 'three', 'four'])
    expect(wrapText('unbreakable', 4)).toEqual(['unbreakable'])
  })
})
