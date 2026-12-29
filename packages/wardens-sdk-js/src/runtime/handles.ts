import { isHandleRef, type HandleRef } from './protocol';

/** A wasm-bindgen object: `free` drops it; `destroy`, where it exists, zeroizes it first. */
export interface Freeable {
  free(): void;
  destroy?(): void;
}

/** An instance-side failure that is not the WASM's own: a stale handle, an unknown op. */
export class Fault extends Error {}

/**
 * The objects an instance holds for the host, which names them by id. Ids carry the instance's
 * generation, so a handle of a worker that died never names an object of its successor.
 */
export class HandleTable {
  private next = 1;
  private readonly entries = new Map<string, { type: string; obj: Freeable }>();

  constructor(private readonly prefix: string) {}

  add<T extends string>(type: T, obj: Freeable): HandleRef<T> {
    const handle = `${this.prefix}${this.next++}`;
    this.entries.set(handle, { type, obj });
    return { handle, type };
  }

  get<O>(ref: unknown, type: string): O {
    const entry = isHandleRef(ref) ? this.entries.get(ref.handle) : undefined;
    if (!entry) throw new Fault('stale handle: its object was freed or its worker is gone');
    if (entry.type !== type) throw new Fault(`a ${entry.type} handle where a ${type} is expected`);
    return entry.obj as O;
  }

  /** Destroys (zeroizing keys) and frees one object; an unknown handle is a fault. */
  free(ref: unknown): void {
    const entry = isHandleRef(ref) ? this.entries.get(ref.handle) : undefined;
    if (!entry || !isHandleRef(ref)) throw new Fault('stale handle: nothing to free');
    this.entries.delete(ref.handle);
    release(entry.obj);
  }

  /** Destroys and frees every object; returns how many there were. */
  destroyAll(): number {
    const all = [...this.entries.values()];
    this.entries.clear();
    all.forEach(({ obj }) => release(obj));
    return all.length;
  }

  get size(): number {
    return this.entries.size;
  }
}

const release = (obj: Freeable) => {
  try {
    obj.destroy?.();
  } finally {
    obj.free();
  }
};
