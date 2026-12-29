import type { Role } from './types';

/** The plain object every WASM export throws (a trap is a `RuntimeError` instead). */
export interface WasmErrorObject {
  kind: string;
  reason: string;
  detail?: string;
  /** A u64 as a decimal string. */
  min?: string;
}

/** Host to instance. `inline` is the in-process instance that serves every role. */
export type ToInstance =
  | { type: 'init'; module: WebAssembly.Module; role: Role | 'inline'; generation: number }
  | { type: 'call'; id: number; op: string; args: unknown[] };

/** Why a call failed, as structured data: an export's error object, a trap, or anything else. */
export type ErrorPayload =
  | { type: 'wasm'; value: WasmErrorObject }
  | { type: 'trap'; message: string }
  | { type: 'fault'; message: string };

/** Instance to host. */
export type FromInstance =
  | { type: 'ready' }
  | { type: 'init-error'; message: string }
  | { type: 'result'; id: number; value: unknown }
  | { type: 'error'; id: number; error: ErrorPayload }
  | { type: 'progress'; id: number; value: unknown };

/** A wasm-bindgen object kept in an instance's handle table, named by its id. */
export interface HandleRef<T extends string = string> {
  readonly handle: string;
  readonly type: T;
}

export const isHandleRef = (value: unknown): value is HandleRef =>
  typeof value === 'object' &&
  value !== null &&
  typeof (value as HandleRef).handle === 'string' &&
  typeof (value as HandleRef).type === 'string';

export const isWasmErrorObject = (value: unknown): value is WasmErrorObject =>
  typeof value === 'object' &&
  value !== null &&
  !(value instanceof Error) &&
  typeof (value as WasmErrorObject).kind === 'string' &&
  typeof (value as WasmErrorObject).reason === 'string';

export const messageOf = (err: unknown): string =>
  err instanceof Error
    ? err.message
    : typeof err === 'string'
      ? err
      : typeof (err as { message?: unknown })?.message === 'string'
        ? (err as { message: string }).message
        : 'unknown error';
