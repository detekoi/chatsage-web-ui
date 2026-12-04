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
      db.store.set(path, options?.merge ? { ...(db.store.get(path) ?? {}), ...data } : { ...data });
    },
    update: async (data: Record<string, unknown>) => {
      if (!db.store.has(path)) throw new Error("NOT_FOUND");
      db.store.set(path, { ...db.store.get(path), ...data });
    },
    create: async (data: Record<string, unknown>) => {
      if (db.store.has(path)) throw Object.assign(new Error("ALREADY_EXISTS"), { code: 6 });
      db.store.set(path, { ...data });
    },
    delete: async () => {
      db.store.delete(path);
    },
  };
}
