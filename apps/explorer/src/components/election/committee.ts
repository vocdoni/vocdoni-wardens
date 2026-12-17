import type { CommitteeMember } from '~types/api'

/** A member's name by committee index; the API numbers members from 1, not by array position. */
export const memberName = (committee: CommitteeMember[] | undefined, index: number): string =>
  committee?.find((m) => m.index === index)?.displayName || `warden ${index}`
