import { modeOfLayout } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { addOption, checkDraft, clampLimits, draftLayout, draftToMetadata, initialDraft, isEmail, parseEmails, removeOption, setLimit, type Draft } from './draft'

const NOW = Date.parse('2026-12-18T10:00:00Z')

const named = (...titles: string[]) => titles.map((title) => ({ title, description: '' }))

const draft = (change: Partial<Draft> = {}): Draft => ({
  ...initialDraft(new Date(NOW)),
  title: ' Who chairs? ',
  description: ' One question.\nRead it. ',
  options: [{ title: ' Ana ', description: ' Current chair ' }, ...named('Li', 'Sam')],
  ...change,
})

describe('draftToMetadata', () => {
  it('trims every text and keeps line breaks inside a description', () => {
    expect(draftToMetadata(draft())).toEqual({
      title: 'Who chairs?',
      description: 'One question.\nRead it.',
      layout: {
        type: 'single',
        options: [
          { title: 'Ana', description: 'Current chair' },
          { title: 'Li', description: '' },
          { title: 'Sam', description: '' },
        ],
      },
      access: 'links',
    })
  })

  it('writes min and max for multiple choice only, inside the options, and lets min be 0', () => {
    expect(draftLayout(draft({ layout: 'multiple', min: 2, max: 9 }))).toMatchObject({ type: 'multiple', min: 2, max: 3 })
    expect(draftLayout(draft({ layout: 'multiple', min: 0, max: 2 }))).toMatchObject({ type: 'multiple', min: 0, max: 2 })
    const single = draftLayout(draft({ layout: 'single', min: 2, max: 3 }))
    expect(single).not.toHaveProperty('min')
    expect(single).not.toHaveProperty('max')
  })

  it('keeps the blank option for single choice only', () => {
    expect(draftLayout(draft({ blank: true }))).toMatchObject({ type: 'single', blank: true })
    expect(draftLayout(draft())).not.toHaveProperty('blank')
    for (const layout of ['multiple', 'ranked', 'yesno'] as const) expect(draftLayout(draft({ layout, blank: true }))).not.toHaveProperty('blank')
  })

  it('writes a yes/no list as statements', () => {
    expect(draftLayout(draft({ layout: 'yesno', options: named(' Approve the budget ', 'Renew the board') }))).toEqual({
      type: 'yesno',
      statements: named('Approve the budget', 'Renew the board'),
    })
  })

  it('gives each layout the ballot mode of SPEC.md 4.5, as the SDK derives it', () => {
    const mode = (change: Partial<Draft>) => {
      const m = modeOfLayout(draftLayout(draft(change)))
      return [m.numFields, Number(m.maxValue), m.uniqueValues, Number(m.minValueSum), Number(m.maxValueSum)]
    }
    expect(mode({ layout: 'single' })).toEqual([3, 1, false, 1, 1])
    expect(mode({ layout: 'single', blank: true })).toEqual([4, 1, false, 1, 1])
    expect(mode({ layout: 'multiple', min: 0, max: 2 })).toEqual([3, 1, false, 0, 2])
    expect(mode({ layout: 'ranked' })).toEqual([3, 2, true, 3, 3])
    expect(mode({ layout: 'yesno', options: named(...Array.from({ length: 64 }, (_, i) => `S${i}`)) })).toEqual([64, 1, false, 0, 64])
  })

  it('names the gate for open access and for nothing else', () => {
    expect(draftToMetadata(draft({ access: 'open' }), 'https://gate.example.org').gate).toBe('https://gate.example.org')
    expect(draftToMetadata(draft({ access: 'email' }), 'https://gate.example.org')).not.toHaveProperty('gate')
    expect(draftToMetadata(draft({ access: 'links' }), 'https://gate.example.org')).not.toHaveProperty('gate')
  })
})

describe('checkDraft', () => {
  it('accepts a complete draft in each access mode', () => {
    expect(checkDraft(draft(), NOW)).toBeUndefined()
    expect(checkDraft(draft({ access: 'email', emails: 'a@example.org\nb@example.org' }), NOW)).toBeUndefined()
    expect(checkDraft(draft({ access: 'open', maxVoters: '500' }), NOW)).toBeUndefined()
  })

  it('accepts each of the four layouts', () => {
    expect(checkDraft(draft({ layout: 'multiple', min: 0, max: 3 }), NOW)).toBeUndefined()
    expect(checkDraft(draft({ layout: 'ranked' }), NOW)).toBeUndefined()
    expect(checkDraft(draft({ layout: 'yesno', options: named(...Array.from({ length: 64 }, (_, i) => `S${i}`)) }), NOW)).toBeUndefined()
  })

  it('names what is missing', () => {
    expect(checkDraft(draft({ title: ' ' }), NOW)).toMatch(/title/)
    expect(checkDraft(draft({ options: named('A') }), NOW)).toMatch(/2 to 12 options/)
    expect(checkDraft(draft({ options: named('A', ' ') }), NOW)).toMatch(/Every option needs a name/)
    expect(checkDraft(draft({ options: named('A', 'a ') }), NOW)).toMatch(/Two options have the same text/)
    expect(checkDraft(draft({ layout: 'yesno', options: named('A', ' ') }), NOW)).toMatch(/Every statement needs its text/)
  })

  it('bounds options at 12 and the statements of a yes/no list at 64', () => {
    const lines = (n: number) => named(...Array.from({ length: n }, (_, i) => `O${i}`))
    expect(checkDraft(draft({ options: lines(12) }), NOW)).toBeUndefined()
    for (const layout of ['single', 'multiple', 'ranked'] as const) expect(checkDraft(draft({ layout, options: lines(13) }), NOW)).toMatch(/2 to 12 options/)
    expect(checkDraft(draft({ layout: 'yesno', options: lines(13) }), NOW)).toBeUndefined()
    expect(checkDraft(draft({ layout: 'yesno', options: lines(65) }), NOW)).toMatch(/2 to 64 statements/)
    expect(checkDraft(draft({ layout: 'yesno', options: lines(1) }), NOW)).toMatch(/2 to 64 statements/)
  })

  it('refuses an end that is past or too far', () => {
    expect(checkDraft(draft({ end: '2026-12-18T09:00' }), Date.parse('2026-12-18T12:00'))).toMatch(/future/)
    expect(checkDraft(draft({ end: '2029-01-01T00:00' }), NOW)).toMatch(/366 days/)
    expect(checkDraft(draft({ end: '' }), NOW)).toMatch(/when voting ends/)
  })

  it('checks the voters of each access mode', () => {
    expect(checkDraft(draft({ voterCount: '0' }), NOW)).toMatch(/1 to 50 voter links/)
    expect(checkDraft(draft({ voterCount: '51' }), NOW)).toMatch(/1 to 50 voter links/)
    expect(checkDraft(draft({ access: 'email', emails: '' }), NOW)).toMatch(/at least one/)
    expect(checkDraft(draft({ access: 'email', emails: 'a@example.org, not-an-address' }), NOW)).toMatch(/"not-an-address" is not an e-mail address/)
    expect(checkDraft(draft({ access: 'email', emails: 'a@example.org\nA@Example.org' }), NOW)).toMatch(/twice/)
    const many = Array.from({ length: 51 }, (_, i) => `v${i}@example.org`).join('\n')
    expect(checkDraft(draft({ access: 'email', emails: many }), NOW)).toMatch(/At most 50/)
    expect(checkDraft(draft({ access: 'open', maxVoters: '0' }), NOW)).toMatch(/how many people/)
  })

  it('checks the committee', () => {
    expect(checkDraft(draft({ theta: '1' }), NOW)).toMatch(/Advanced/)
    expect(checkDraft(draft({ nu: '3', theta: '4' }), NOW)).toMatch(/Advanced/)
    expect(checkDraft(draft({ nu: '3', theta: '2', quorumQ: '1' }), NOW)).toMatch(/Advanced/)
  })
})

describe('helpers', () => {
  it('reads a pasted address list', () => {
    expect(parseEmails(' A@x.org,b@x.org;\n\n c@x.org ')).toEqual(['a@x.org', 'b@x.org', 'c@x.org'])
    expect(isEmail('a@x.org')).toBe(true)
    expect(isEmail('a@@x.org')).toBe(false)
    expect(isEmail('a b@x.org')).toBe(false)
    expect(isEmail(`${'a'.repeat(250)}@x.org`)).toBe(false)
  })

  it('keeps the limits of a multiple choice ballot in range: 0 ≤ min ≤ max ≤ options, max ≥ 1', () => {
    expect(clampLimits(draft({ min: 0, max: 0 }))).toEqual({ min: 0, max: 1 })
    expect(clampLimits(draft({ min: -1, max: 2 }))).toEqual({ min: 0, max: 2 })
    expect(clampLimits(draft({ min: 3, max: 2 }))).toEqual({ min: 2, max: 2 })
    expect(clampLimits(draft({ min: 1, max: 99 }))).toEqual({ min: 1, max: 3 })
  })
})

describe('limits of a multiple choice ballot', () => {
  const d = draft({ layout: 'multiple', min: 1, max: 3 })

  it('stay as set when an option is added', () => {
    expect(addOption(d)).toMatchObject({ min: 1, max: 3 })
    expect(addOption(d).options).toHaveLength(4)
  })

  it('are clamped for good when an option is removed', () => {
    const smaller = removeOption(d, 0)
    expect(smaller).toMatchObject({ min: 1, max: 2 })
    expect(addOption(smaller)).toMatchObject({ min: 1, max: 2 })
  })

  it('never cross and never leave the options', () => {
    expect(setLimit(d, 'min', 9)).toMatchObject({ min: 3, max: 3 })
    expect(setLimit({ ...d, min: 2 }, 'max', 1)).toMatchObject({ min: 1, max: 1 })
    expect(setLimit(d, 'max', 0)).toMatchObject({ min: 1, max: 1 })
  })

  it('take a minimum of 0, "may select none", and never a maximum of 0', () => {
    expect(setLimit(d, 'min', 0)).toMatchObject({ min: 0, max: 3 })
    expect(setLimit({ ...d, min: 0 }, 'max', 0)).toMatchObject({ min: 0, max: 1 })
  })
})
