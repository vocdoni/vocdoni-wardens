import type * as Glue from '#wasm-glue';
import { Fault, HandleTable } from './handles';
import { OPS, type OpDef, type OpName } from './ops';
import {
  isWasmErrorObject,
  messageOf,
  type ErrorPayload,
  type FromInstance,
  type ToInstance,
} from './protocol';
import type { Role } from './types';

export type Reply = (message: FromInstance, transfer?: ArrayBuffer[]) => void;

/** The instance side of the RPC: one per worker, or one in-process instance in inline mode. */
export interface Server {
  handle(message: ToInstance, reply: Reply): void;
}

// Reports and progress cross a structured clone; a Map (a serde map) is sent as an object.
const cloneable = (value: unknown): unknown =>
  value instanceof Map ? Object.fromEntries(value as Map<string, unknown>) : value;

// Result bytes are fresh copies made by the glue: their buffers move instead of being copied.
const transferOf = (value: unknown): ArrayBuffer[] => {
  const owned = (v: unknown): v is Uint8Array =>
    v instanceof Uint8Array &&
    v.buffer instanceof ArrayBuffer &&
    v.byteOffset === 0 &&
    v.byteLength === v.buffer.byteLength;
  if (owned(value)) return [value.buffer as ArrayBuffer];
  if (Array.isArray(value)) return value.filter(owned).map(v => v.buffer as ArrayBuffer);
  return [];
};

const payloadOf = (err: unknown): ErrorPayload => {
  if (err instanceof WebAssembly.RuntimeError) return { type: 'trap', message: err.message };
  if (isWasmErrorObject(err)) {
    const { kind, reason, detail, min } = err;
    return { type: 'wasm', value: { kind, reason, detail, min } };
  }
  return { type: 'fault', message: messageOf(err) };
};

/**
 * Serves the RPC of `ops` over `glue`. After a trap the instance is unusable, so every later
 * call fails as a trap too; the host discards a trapped worker.
 */
export const createServer = (glue: typeof Glue): Server => {
  let state: { role: Role | 'inline'; handles: HandleTable } | undefined;
  let trapped: string | undefined;

  const run = async (id: number, op: string, args: unknown[], reply: Reply) => {
    try {
      if (trapped !== undefined) throw new WebAssembly.RuntimeError(trapped);
      if (!state) throw new Fault('the instance is not initialized');
      const entry = Object.prototype.hasOwnProperty.call(OPS, op)
        ? (OPS[op as OpName] as OpDef<unknown[], unknown>)
        : undefined;
      if (!entry) throw new Fault(`unknown op ${op}`);
      if (state.role !== 'inline' && !entry.roles.includes(state.role)) {
        throw new Fault(`op ${op} is not served by a ${state.role} instance`);
      }
      const ctx = {
        glue,
        handles: state.handles,
        progress: (value: unknown) => reply({ type: 'progress', id, value: cloneable(value) }),
      };
      const value = cloneable(await entry.run(ctx, ...args));
      reply({ type: 'result', id, value }, transferOf(value));
    } catch (err) {
      const error = payloadOf(err);
      if (error.type === 'trap') trapped ??= error.message;
      reply({ type: 'error', id, error });
    }
  };

  return {
    handle(message, reply) {
      if (message.type === 'init') {
        try {
          glue.initSync({ module: message.module });
          state = { role: message.role, handles: new HandleTable(`g${message.generation}.`) };
          reply({ type: 'ready' });
        } catch (err) {
          reply({ type: 'init-error', message: messageOf(err) });
        }
      } else if (message.type === 'call') {
        void run(message.id, message.op, message.args, reply);
      }
    },
  };
};
