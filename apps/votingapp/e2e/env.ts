/**
 * Where the suite points; every value comes from the environment (docker/compose.testnet.yml).
 *
 *   VOTINGAPP_URL            the voting app, as the browser reaches it
 *   EXPLORER_URL             the explorer the app's links open
 *   HUB_URL                  the hub, as the browser reaches it
 *   GATE_URL                 the gate, as the browser reaches it
 *   GATE_OUTBOX              the gate's mail outbox, mounted read-only
 *   VOTINGAPP_ELECTIONS_FILE where the elections made here are written, for the explorer suite
 *   E2E_SCREENS_DIR          optional: a directory that gets a screenshot of each screen of the suite
 */
const need = (name: string) => {
  const value = process.env[name]
  if (!value) throw new Error(`the voting app suite needs ${name}`)
  return value
}

export const VOTINGAPP_URL = need('VOTINGAPP_URL')
export const EXPLORER_URL = need('EXPLORER_URL')
export const HUB_URL = need('HUB_URL')
export const GATE_URL = need('GATE_URL')
export const GATE_OUTBOX = need('GATE_OUTBOX')
export const ELECTIONS_FILE = need('VOTINGAPP_ELECTIONS_FILE')
export const SCREENS_DIR = process.env.E2E_SCREENS_DIR
