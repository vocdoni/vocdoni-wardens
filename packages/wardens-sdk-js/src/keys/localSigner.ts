import { ConfigError, InvalidInputError, SignerError } from '../errors';
import type { HandleRef } from '../runtime/protocol';
import type { Runtime } from '../runtime/runtime';
import type { WardensRuntime } from '../runtime/types';
import type { Hex } from '../types';
import { hexToBytes } from '../utils/hex';
import { parsePublicKey, SEED_BYTES } from './serialize';
import { checkEncoded, encodeSignRequest, runtimeOption } from './signRequest';
import type { SignRequest, WardensSigner } from './types';

/** Options of {@link LocalSigner.generate} and {@link LocalSigner.fromSeed}. */
export interface LocalSignerOptions {
  /** Allow `exportSeed()`. Default false. */
  extractable?: boolean;
  /** The runtime whose `keys` worker holds the key. Default: the shared default runtime. */
  runtime?: WardensRuntime;
}

type Key = HandleRef<'SecretKey'>;

const destroyedError = () => new SignerError('destroyed', 'the key was destroyed');

const checkOptions = (options: unknown): { extractable: boolean; runtime: Runtime } => {
  const runtime = runtimeOption(options);
  const extractable = (options as LocalSignerOptions | undefined)?.extractable ?? false;
  if (typeof extractable !== 'boolean') throw new ConfigError('extractable must be a boolean');
  return { extractable, runtime };
};

/**
 * An ML-DSA-65 key held in the `keys` worker of its runtime, with a lifetime of its own: an SDK
 * never destroys it. Non-extractable means only that this API never exports the seed; it is not
 * hardware-backed and does not resist a compromised page or modified SDK code (SDK spec §2).
 */
export class LocalSigner implements WardensSigner {
  readonly algorithm = 'ML-DSA-65' as const;
  private destroying?: Promise<void>;

  private constructor(
    private readonly runtime: Runtime,
    private readonly key: Key,
    private readonly publicKey: Uint8Array,
    /** Whether `exportSeed()` is allowed. */
    readonly extractable: boolean
  ) {}

  /** A fresh key drawn inside WASM; its seed never reaches JavaScript. */
  static async generate(options?: LocalSignerOptions): Promise<LocalSigner> {
    const { extractable, runtime } = checkOptions(options);
    return LocalSigner.open(runtime, await runtime.keysCall('key_generate', [extractable]), {
      extractable,
    });
  }

  /**
   * Copies a 32-byte seed into WASM. A Uint8Array argument is zeroed, on success and on error; a
   * hex string cannot be wiped.
   */
  static async fromSeed(
    seed: Uint8Array | Hex,
    options?: LocalSignerOptions
  ): Promise<LocalSigner> {
    let copy: Uint8Array | undefined;
    try {
      if (seed instanceof Uint8Array) {
        copy = new Uint8Array(seed);
        seed.fill(0);
      } else if (typeof seed === 'string') {
        try {
          copy = hexToBytes(seed, 'the seed');
        } catch {
          // The input is left out of the error: it may be most of a seed.
          throw new InvalidInputError('seed', 'a seed is 64 hex characters');
        }
      } else {
        throw new InvalidInputError('seed', 'a seed is a Uint8Array or hex');
      }
      if (copy.length !== SEED_BYTES) {
        throw new InvalidInputError('seed', `a seed is ${SEED_BYTES} bytes`);
      }
      const { extractable, runtime } = checkOptions(options);
      // Moved, not copied, into the keys instance, which zeroes it after reading.
      const key = await runtime.keysCall('key_from_seed', [copy, extractable], {
        transfer: [copy.buffer as ArrayBuffer],
      });
      return await LocalSigner.open(runtime, key, { extractable });
    } finally {
      // Detached once transferred (length 0); otherwise still ours to wipe.
      if (copy?.byteLength) copy.fill(0);
    }
  }

  private static async open(
    runtime: Runtime,
    key: Key,
    { extractable }: { extractable: boolean }
  ): Promise<LocalSigner> {
    try {
      const publicKey = parsePublicKey(await runtime.keysCall('SecretKey.public_key', [key]));
      return new LocalSigner(runtime, key, publicKey, extractable);
    } catch (err) {
      await runtime.keysCall('SecretKey.destroy', [key]).catch(() => undefined);
      throw err;
    }
  }

  /** The 1,952-byte verifying key. */
  getPublicKey(): Promise<Uint8Array> {
    return this.live().then(() => this.publicKey.slice());
  }

  /**
   * Runs the checks of `checkSignRequest` (first outside the keys instance, then again in it),
   * then signs. The keys instance also refuses a create request naming another organizer key
   * and a ballot of another voter. Throws `SignerError` `bad_request` or `destroyed`.
   */
  async sign(request: SignRequest): Promise<Uint8Array> {
    await this.live();
    const encoded = encodeSignRequest(request);
    // Request bytes are parsed in an instance without keys before the keys instance sees them.
    await checkEncoded(this.runtime, encoded);
    await this.live();
    return await this.runtime.keysCall('SecretKey.sign_request', [this.key, ...encoded]);
  }

  /**
   * A copy of the seed, which the caller should wipe after use.
   * @throws SignerError `not_extractable` unless created with `extractable: true`.
   */
  async exportSeed(): Promise<Uint8Array> {
    await this.live();
    return await this.runtime.keysCall('SecretKey.export_seed', [this.key]);
  }

  /**
   * Frees and zeroizes the key in Rust and resolves on the worker's acknowledgement. Later calls
   * fail with `SignerError` `destroyed`; signatures issued before stay valid.
   */
  destroy(): Promise<void> {
    this.destroying ??= this.runtime.destroyed
      ? Promise.resolve()
      : this.runtime.keysCall('SecretKey.destroy', [this.key]).catch((err: unknown) => {
          // A runtime destroyed meanwhile zeroized every key and acknowledged it.
          if (!this.runtime.destroyed) throw err;
        });
    return this.destroying;
  }

  private live(): Promise<void> {
    if (this.destroying || this.runtime.destroyed) return Promise.reject(destroyedError());
    return Promise.resolve();
  }
}
