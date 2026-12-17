/** What differs between the apps built on this package. */
export interface AppConfig {
  /** Prefix of the app's localStorage keys, so two apps on one origin keep their own settings. */
  storagePrefix: string
  /** How messages name the app, after "this": `explorer`, `app`. */
  noun: string
  /** How often hub data is polled: the hub pushes nothing. */
  pollMs: number
}

export const storageKeys = (storagePrefix: string) => ({
  hub: `${storagePrefix}.hubUrl`,
  trust: `${storagePrefix}.trust.v1`,
})
