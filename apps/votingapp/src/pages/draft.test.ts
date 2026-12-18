import { describe, expect, it } from 'vitest'
import { addOption, checkDraft, clampLimits, draftToMetadata, fieldCount, initialDraft, isEmail, newQuestion, parseEmails, removeOption, setLimit, type Draft, type QuestionDraft } from './draft'

const NOW = Date.parse('2026-12-18T10:00:00Z')

const question = (change: Partial<QuestionDraft> = {}): QuestionDraft => ({
  ...newQuestion(),
  title: ' Who chairs? ',
  options: [
    { title: ' Ana ', description: ' Current chair ' },
    { title: 'Li', description: '' },
    { title: 'Sam', description: '' },
  ],
  ...change,
})

const draft = (change: Partial<Draft> = {}): Draft => ({
  ...initialDraft(new Date(NOW)),
  title: ' Assembly ',
  description: ' Two questions.\nRead both. ',
  questions: [question()],
  ...change,
})

describe('draftToMetadata', () => {
  it('trims every text and keeps line breaks inside a description', () => {
    const meta = draftToMetadata(draft())
    expect(meta).toEqual({
      title: 'Assembly',
      description: 'Two questions.\nRead both.',
      questions: [
        {
          title: 'Who chairs?',
          description: '',
          type: 'single',
          options: [
            { title: 'Ana', description: 'Current chair' },
            { title: 'Li', description: '' },
            { title: 'Sam', description: '' },
          ],
        },
      ],
      access: 'links',
    })
  })

  it('writes min and max for multiple choice only, inside the options', () => {
    const multiple = draftToMetadata(draft({ questions: [question({ type: 'multiple', min: 2, max: 9 })] })).questions[0]
    expect(multiple).toMatchObject({ type: 'multiple', min: 2, max: 3 })
    const single = draftToMetadata(draft({ questions: [question({ type: 'single', min: 2, max: 3 })] })).questions[0]
    expect(single).not.toHaveProperty('min')
    expect(single).not.toHaveProperty('max')
  })

  it('keeps the blank option for single and multiple and drops it for a ranking', () => {
    const of = (type: QuestionDraft['type']) => draftToMetadata(draft({ questions: [question({ type, blank: true })] })).questions[0]
    expect(of('single').blank).toBe(true)
    expect(of('multiple').blank).toBe(true)
    expect(of('ranked')).not.toHaveProperty('blank')
    expect(draftToMetadata(draft()).questions[0]).not.toHaveProperty('blank')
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

  it('names what is missing', () => {
    expect(checkDraft(draft({ title: ' ' }), NOW)).toMatch(/title/)
    expect(checkDraft(draft({ questions: [question({ title: '' })] }), NOW)).toMatch(/needs a title/)
    expect(checkDraft(draft({ questions: [question({ options: [{ title: 'A', description: '' }] })] }), NOW)).toMatch(/2 to 12 options/)
    expect(checkDraft(draft({ questions: [question({ options: [{ title: 'A', description: '' }, { title: ' ', description: '' }] })] }), NOW)).toMatch(/every option needs a name/)
    expect(checkDraft(draft({ questions: [question({ options: [{ title: 'A', description: '' }, { title: 'a ', description: '' }] })] }), NOW)).toMatch(/same name/)
  })

  it('bounds questions, options and ballot fields', () => {
    expect(checkDraft(draft({ questions: Array.from({ length: 9 }, () => question()) }), NOW)).toMatch(/1 to 8 questions/)
    const twelve = Array.from({ length: 12 }, (_, i) => ({ title: `O${i}`, description: '' }))
    // 6 questions of 12 options are 72 fields: over the 64 a ballot can carry.
    expect(checkDraft(draft({ questions: Array.from({ length: 6 }, () => question({ options: twelve })) }), NOW)).toMatch(/at most 64 options/)
    expect(fieldCount([question({ blank: true }), question({ type: 'ranked', blank: true })])).toBe(7)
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

  it('keeps the limits of a multiple choice question in range', () => {
    expect(clampLimits(question({ min: 0, max: 0 }))).toEqual({ min: 1, max: 1 })
    expect(clampLimits(question({ min: 3, max: 2 }))).toEqual({ min: 2, max: 2 })
    expect(clampLimits(question({ min: 1, max: 99 }))).toEqual({ min: 1, max: 3 })
  })
})

describe('limits of a multiple choice question', () => {
  const q = question({ type: 'multiple', min: 1, max: 3 })

  it('stay as set when an option is added', () => {
    expect(addOption(q)).toMatchObject({ min: 1, max: 3 })
    expect(addOption(q).options).toHaveLength(4)
  })

  it('are clamped for good when an option is removed', () => {
    const smaller = removeOption(q, 0)
    expect(smaller).toMatchObject({ min: 1, max: 2 })
    expect(addOption(smaller)).toMatchObject({ min: 1, max: 2 })
  })

  it('never cross and never leave the options', () => {
    expect(setLimit(q, 'min', 9)).toMatchObject({ min: 3, max: 3 })
    expect(setLimit({ ...q, min: 2 }, 'max', 1)).toMatchObject({ min: 1, max: 1 })
    expect(setLimit(q, 'max', 0)).toMatchObject({ min: 1, max: 1 })
  })
})
