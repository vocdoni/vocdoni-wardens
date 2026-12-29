import { LocalSigner, WardensSDK, publicKeyToHex, publicKeyToVoterId, seedToHex } from '@vocdoni/wardens-sdk'

/** A fresh demo key: the seed is exported so the browser can store it and sign again later. */
export interface DemoKey {
  seed: string
  publicKey: string
}

export const newDemoKey = async (): Promise<DemoKey> => {
  const signer = await LocalSigner.generate({ extractable: true })
  try {
    const seed = await signer.exportSeed()
    const hex = seedToHex(seed)
    seed.fill(0)
    return { seed: hex, publicKey: publicKeyToHex(await signer.getPublicKey()) }
  } finally {
    await signer.destroy()
  }
}

/** The public key and voter id of a seed, as a personal link carries it. */
export const keyOfSeed = async (seed: string): Promise<DemoKey & { voterId: string }> => {
  const signer = await LocalSigner.fromSeed(seed)
  try {
    const publicKey = publicKeyToHex(await signer.getPublicKey())
    return { seed, publicKey, voterId: await publicKeyToVoterId(publicKey) }
  } finally {
    await signer.destroy()
  }
}

export const voterIdOf = (publicKey: string) => publicKeyToVoterId(publicKey)

/** The anchor a signing SDK is built with: the list text and whose it is. Never the hub's own. */
export interface Anchor {
  text: string
  source: 'user' | 'config'
}

/**
 * Runs `fn` with an SDK that signs with the given seed, then destroys both. Every signed call
 * (create, close, cast) needs the trusted list: the SDK checks the hub's data against it first.
 */
export const withSigningSdk = async <T>(
  hubUrl: string,
  anchor: Anchor,
  seed: string,
  fn: (sdk: WardensSDK) => Promise<T>
): Promise<T> => {
  const signer = await LocalSigner.fromSeed(seed)
  try {
    const sdk = new WardensSDK({ hubUrl, trustedWardens: anchor.text, trustSource: anchor.source, signer })
    try {
      await sdk.init()
      return await fn(sdk)
    } finally {
      await sdk.destroy()
    }
  } finally {
    await signer.destroy()
  }
}
