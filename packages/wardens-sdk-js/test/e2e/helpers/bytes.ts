/** Bytes of hex, with or without `0x`. */
export const hexToBytes = (hex: string) =>
  Uint8Array.from(Buffer.from(hex.replace(/^0x/, ''), 'hex'));
