/** The protocol versions a build of the SDK speaks. */
export interface ProtocolVersions {
  protocol: number;
  params: number;
  package: number;
  envelope: number;
  policy: number;
  proofSuite: readonly [number, number];
}

// Mirrors the Rust constants (wire.rs, params.rs, package.rs, wardens-ballot params.rs);
// test/protocol/unit pins them against those sources.
export const PROTOCOL_VERSIONS: Readonly<ProtocolVersions> = Object.freeze({
  protocol: 10,
  params: 5,
  package: 8,
  envelope: 2,
  policy: 3,
  proofSuite: Object.freeze([0xb5, 0xc5]) as readonly [number, number],
});
