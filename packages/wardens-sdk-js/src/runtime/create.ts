import { platform } from '#platform';
import { ConfigError } from '../errors';
import { WASM_SHA256 } from './pin';
import { Runtime } from './runtime';
import type { RuntimeOptions, WardensRuntime } from './types';

/**
 * Creates a runtime: nothing is loaded until a call needs WASM. The caller owns it and ends it
 * with `destroy()`; an SDK given it never does. Throws `ConfigError` on invalid options.
 */
export const createRuntime = (options: RuntimeOptions = {}): WardensRuntime =>
  new Runtime(options, platform, WASM_SHA256);

let shared: Runtime | undefined;

/** The runtime of every SDK, signer and helper given none, created on first use. */
export const defaultRuntime = (): Runtime => {
  if (!shared || shared.destroyed) shared = new Runtime({}, platform, WASM_SHA256);
  return shared;
};

/** The runtime behind a {@link WardensRuntime}; only {@link createRuntime} makes one. */
export const runtimeOf = (runtime: WardensRuntime): Runtime => {
  if (!(runtime instanceof Runtime)) {
    throw new ConfigError('runtime must come from createRuntime() or be its options');
  }
  return runtime;
};

export const isRuntime = (value: unknown): value is WardensRuntime => value instanceof Runtime;
