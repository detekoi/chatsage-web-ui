/**
 * A small in-memory stand-in for the parts of Firestore these routes use:
 * collection().doc().collection()..., get, set (with merge), update, create, delete, and a
 * collection get(). Paths are kept as "a/b/c/d" strings.
 */

export class FakeFirestore {
  readonly store = new Map<string, Record<string, unknown>>();

  seed(path: string, data: Record<string, unknown>) {
    this.store.set(path, data);
  }

  read(path: string) {
    return this.store.get(path);
  }

  collection(name: string) {
    return makeCollection(this, name);
  }

  /** Runs the callback one time. Reads are direct, and writes apply after the callback returns. */
  async runTransaction<T>(fn: (tx: FakeTransaction) => Promise<T>): Promise<T> {
    const writes: Array<() => Promise<void>> = [];
    const tx: FakeTransaction = {
      get: (ref) => ref.get(),
      set: (ref, data, options) => void writes.push(() => ref.set(data, options)),
      create: (ref, data) => void writes.push(() => ref.create(data)),
      update: (ref, data) => void writes.push(() => ref.update(data)),
      delete: (ref) => void writes.push(() => ref.delete()),
    };
    const result = await fn(tx);
    for (const write of writes) await write();
    return result;
  }
}

type FakeDoc = ReturnType<typeof makeDoc>;
interface FakeTransaction {
  get(ref: FakeDoc): ReturnType<FakeDoc["get"]>;
  set(ref: FakeDoc, data: Record<string, unknown>, options?: { merge?: boolean }): void;
  create(ref: FakeDoc, data: Record<string, unknown>): void;
  update(ref: FakeDoc, data: Record<string, unknown>): void;
  delete(ref: FakeDoc): void;
}

/** Real Firestore refuses a field with the value `undefined`, at any depth. The fake does too. */
function rejectUndefined(data: unknown, at = "") {
  if (data === undefined) throw new Error(`Cannot use "undefined" as a Firestore value (found in field "${at}")`);
  if (data && typeof data === "object" && Object.getPrototypeOf(data) === Object.prototype) {
    for (const [key, value] of Object.entries(data)) rejectUndefined(value, at ? `${at}.${key}` : key);
  }
}

function makeCollection(db: FakeFirestore, path: string) {
  return {
    path,
    doc: (id: string) => makeDoc(db, `${path}/${id}`),
    get: async () => {
      const depth = path.split("/").length + 1;
      const docs = [...db.store.entries()]
        .filter(([key]) => key.startsWith(`${path}/`) && key.split("/").length === depth)
        .map(([key, data]) => ({ id: key.split("/").pop() as string, exists: true, data: () => ({ ...data }) }));
      return { docs, empty: docs.length === 0 };
    },
  };
}

function makeDoc(db: FakeFirestore, path: string) {
  return {
    path,
    id: path.split("/").pop() as string,
    collection: (name: string) => makeCollection(db, `${path}/${name}`),
    get: async () => {
      const data = db.store.get(path);
      return { exists: data !== undefined, id: path.split("/").pop(), data: () => (data ? { ...data } : undefined) };
    },
    set: async (data: Record<string, unknown>, options?: { merge?: boolean }) => {
      rejectUndefined(data);
      db.store.set(path, options?.merge ? { ...(db.store.get(path) ?? {}), ...data } : { ...data });
    },
    update: async (data: Record<string, unknown>) => {
      rejectUndefined(data);
      if (!db.store.has(path)) throw new Error("NOT_FOUND");
      db.store.set(path, { ...db.store.get(path), ...data });
    },
    create: async (data: Record<string, unknown>) => {
      rejectUndefined(data);
      if (db.store.has(path)) throw Object.assign(new Error("ALREADY_EXISTS"), { code: 6 });
      db.store.set(path, { ...data });
    },
    delete: async () => {
      db.store.delete(path);
    },
  };
}
