import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import {
  loadElections,
  removeElection,
  saveElections,
  upsertElection,
  type StoredElection,
  type StoredElections,
} from '~store/elections'

interface ElectionsContextType {
  elections: StoredElections
  save: (election: StoredElection) => void
  /** Replaces one election through a pure update; a no-op when it is not stored. */
  update: (hubUrl: string, electionId: string, change: (election: StoredElection) => StoredElection) => void
  forget: (hubUrl: string, electionId: string) => void
}

const ElectionsContext = createContext<ElectionsContextType | undefined>(undefined)

const storage = () => {
  try {
    return window.localStorage
  } catch {
    return undefined
  }
}

/** The elections this browser created, with their demo keys, kept in localStorage. */
export const ElectionsProvider = ({ children }: { children: ReactNode }) => {
  const [elections, setElections] = useState(() => loadElections(storage()))

  const commit = useCallback((change: (state: StoredElections) => StoredElections) => {
    setElections((state) => {
      const next = change(state)
      saveElections(storage(), next)
      return next
    })
  }, [])

  const save = useCallback((election: StoredElection) => commit((s) => upsertElection(s, election)), [commit])
  const update = useCallback(
    (hubUrl: string, electionId: string, change: (election: StoredElection) => StoredElection) =>
      commit((s) => s.map((e) => (e.hubUrl === hubUrl && e.electionId === electionId ? change(e) : e))),
    [commit]
  )
  const forget = useCallback((hubUrl: string, electionId: string) => commit((s) => removeElection(s, hubUrl, electionId)), [commit])

  const value = useMemo(() => ({ elections, save, update, forget }), [elections, save, update, forget])
  return <ElectionsContext.Provider value={value}>{children}</ElectionsContext.Provider>
}

export const useStoredElections = () => {
  const ctx = useContext(ElectionsContext)
  if (!ctx) throw new Error('useStoredElections must be used within ElectionsProvider')
  return ctx
}
