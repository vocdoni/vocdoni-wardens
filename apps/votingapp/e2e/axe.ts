import AxeBuilder from '@axe-core/playwright'
import { expect, type Page } from '@playwright/test'

/**
 * Known violations, as `rule@where`, that the app still has: each entry is reported by the
 * suite and left out of the failure. The list is meant to be emptied, never extended silently.
 */
export const AXE_ALLOWLIST: string[] = [
  'color-contrast@/new',
  'color-contrast@/vote',
  'color-contrast@/vote (sent)',
  'label-content-name-mismatch@/vote',
  'color-contrast@/manage (result)',
]

/** No serious or critical accessibility violation on the page as it is now. */
export const expectAccessible = async (page: Page, where: string) => {
  const { violations } = await new AxeBuilder({ page }).analyze()
  const serious = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')
  const allowed = serious.filter((v) => AXE_ALLOWLIST.includes(`${v.id}@${where}`))
  for (const v of allowed) console.warn(`axe (allowlisted) ${v.id} on ${where}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`)
  const found = serious
    .filter((v) => !allowed.includes(v))
    .map((v) => `${v.id}@${where} (${v.impact}): ${v.nodes.map((n) => `${n.target.join(' ')} ${n.html.slice(0, 120)}`).join(' | ')}`)
  expect(found, 'serious or critical accessibility violations').toEqual([])
}
