/** The eight series colours in their fixed order. Past eight, fold the rest into "Other". */
export const SERIES_COLORS = ['s1', 's2', 's3', 's4', 's5', 's6', 's7', 's8'] as const

export type SeriesColor = (typeof SERIES_COLORS)[number]
export type StatusColor = 'good' | 'warning' | 'critical' | 'neutral'
export type VizColor = SeriesColor | StatusColor

/** The CSS variable behind a `viz.*` theme token, for SVG `fill` and `stroke`. */
export const vizVar = (color: VizColor | 'track' | 'grid' | 'axis') => `var(--chakra-colors-viz-${color})`

/** Series colour by position. It never cycles: a ninth series is drawn neutral. */
export const seriesColor = (index: number): VizColor => SERIES_COLORS[index] ?? 'neutral'

export const INK = 'var(--chakra-colors-fg)'
export const INK_MUTED = 'var(--chakra-colors-fg-muted)'
export const SURFACE = 'var(--chakra-colors-bg-panel)'
export const FONT_BODY = 'var(--chakra-fonts-body)'
export const FONT_MONO = 'var(--chakra-fonts-mono)'

/** A share of a whole as text. A small non-zero share shows as "<1%", never as "0%". */
export const percent = (value: number, total: number) => {
  if (!(total > 0) || !(value >= 0)) return '0%'
  const share = (value / total) * 100
  if (share > 0 && share < 1) return '<1%'
  if (share > 99 && share < 100) return '>99%'
  return `${Math.round(share)}%`
}
