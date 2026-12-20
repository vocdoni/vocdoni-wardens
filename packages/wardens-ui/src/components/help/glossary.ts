export interface GlossaryEntry {
  /** The term as a heading, in sentence case. */
  term: string
  /** One or two short sentences for a reader who knows no cryptography. */
  definition: string
}

/** Plain-language definitions of the words the apps use. `Term` shows one inline; pages can list them all. */
export const GLOSSARY = {
  warden: {
    term: 'Warden',
    definition:
      'An independent guardian who holds a share of every sealed ballot and can never open a ballot alone.',
  },
  hub: {
    term: 'Hub',
    definition:
      'The server that receives sealed ballots and keeps the public log of them, also called the voting service in the voting app. It cannot read a ballot.',
  },
  committee: {
    term: 'Committee (ν)',
    definition: 'The wardens chosen to guard one election. The letter ν (nu) is how many of them there are.',
  },
  threshold: {
    term: 'Threshold (θ)',
    definition:
      'How many wardens must work together to open the totals. The letter θ (theta) is that number, and a smaller group cannot open anything.',
  },
  quorum: {
    term: 'Quorum',
    definition: 'How many wardens must confirm they have stored a batch of ballots before the hub adds it to the log.',
  },
  batch: {
    term: 'Batch',
    definition: 'A group of sealed ballots that the hub logs together. The log is a numbered list of batches.',
  },
  'log-head': {
    term: 'Log head',
    definition:
      'A short fingerprint of the whole ballot log so far. If anyone changed or removed an earlier batch, the fingerprint would no longer match.',
  },
  receipt: {
    term: 'Verification code',
    definition:
      'A code you get after voting, also called a receipt. With it you can check later that your sealed ballot was logged and counted, and it does not show how you voted.',
  },
  revote: {
    term: 'Revote',
    definition:
      'A voter can vote again while voting is open. Only the latest ballot counts, and the earlier ones are marked as superseded.',
  },
  excluded: {
    term: 'Excluded',
    definition:
      'A ballot left out of the count because a warden could not open its share of it. It counts nothing, and an earlier ballot from the same voter does not come back.',
  },
  quarantined: {
    term: 'Quarantined',
    definition:
      'A ballot the hub holds back because a warden refused it without yet proving what is wrong. It is offered to the wardens again later.',
  },
  complaint: {
    term: 'Complaint',
    definition:
      'A warden saying that it cannot open its share of a ballot. The warden must prove this without revealing the ballot.',
  },
  csp: {
    term: 'CSP (credential service)',
    definition:
      'A service that checks who may vote and gives each eligible voter a signed pass. A ballot is accepted only with a valid pass.',
  },
  census: {
    term: 'Census',
    definition: 'The list of who can vote, fixed when the election is created. A ballot from anyone outside it is refused.',
  },
  'open-mode': {
    term: 'Open (captcha) mode',
    definition:
      'Anyone with the link can vote once their device solves a short puzzle that slows down robots. Nothing stops one person from voting several times, so it suits informal polls only.',
  },
  'ballot-proof': {
    term: 'Ballot proof',
    definition:
      'A mathematical proof, carried by every ballot, that it follows the ballot rules. It shows nothing about the vote itself.',
  },
  // `stock` and `verified` stay only until the explorer stops reading them.
  stock: {
    term: 'Stock election',
    definition:
      'A basic election: the count can be checked, but nothing proves each ballot followed the voting rules. The result relies on the voters’ apps filling ballots in correctly.',
  },
  verified: {
    term: 'Verified election',
    definition:
      'An election where every ballot carries a mathematical proof that it follows the ballot rules. The proof shows nothing about the vote itself.',
  },
  'trusted-wardens': {
    term: 'Trusted wardens list',
    definition:
      'Your own list of the wardens you accept. A check uses it so that a hub cannot pass off wardens of its own choosing.',
  },
  'self-consistency': {
    term: 'Self-consistency check',
    definition:
      'A check that uses the hub’s own list of wardens because you gave none. It shows that the hub’s data agrees with itself, which is not an independent check.',
  },
  'counted-set': {
    term: 'Counted set',
    definition: 'The ballots that make up the result: each voter’s latest ballot, minus the excluded ones.',
  },
  'partial-sum': {
    term: 'Partial sum',
    definition:
      'One warden’s piece of the total, added up over all counted ballots. One piece alone shows nothing, and enough pieces together give the total.',
  },
  'key-ceremony': {
    term: 'Key ceremony',
    definition:
      'The setup step before voting. Every warden creates a fresh key for this election and signs it, so voters can seal their ballots for the committee.',
  },
  tally: {
    term: 'Tally',
    definition:
      'The count. The wardens add up their shares and the hub combines these partial sums into the totals, so no single ballot is ever opened.',
  },
  'params-digest': {
    term: 'Params digest',
    definition:
      'A short fingerprint of the election’s settings, such as its wardens, rules and dates. If any setting changed, the fingerprint would change too.',
  },
  'ballot-rules': {
    term: 'Ballot rules',
    definition:
      'What a valid ballot looks like, such as how many options a voter may pick. Every ballot proves that it follows them.',
  },
} as const satisfies Record<string, GlossaryEntry>

export type GlossaryId = keyof typeof GLOSSARY

/** Every entry with its id, in alphabetical order, for a glossary page. */
export const glossaryTerms: (GlossaryEntry & { id: GlossaryId })[] = (Object.keys(GLOSSARY) as GlossaryId[])
  .map((id) => ({ id, ...GLOSSARY[id] }))
  .sort((a, b) => a.term.localeCompare(b.term))
