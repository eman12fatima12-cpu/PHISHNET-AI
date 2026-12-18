import type { UserProfile } from '../types/phishnet';

const DB_NAME = 'phishnet-ai-db';
const DB_VERSION = 1;
const STORE_KV = 'kv';
const STORE_SESSION = 'session';
const STORE_SYNC_QUEUE = 'sync_queue';

export const LEGACY_LOCALSTORAGE_KEY = 'phishnet-offline-workspace-v1';
const CONTINUITY_FALLBACK_KEY = 'phishnet-session-continuity-v1';

export type SessionContinuityMode = 'offline-quick' | 'offline-account' | 'server';

export interface SessionContinuityRecord {
  mode: SessionContinuityMode;
  email: string;
  user: UserProfile;
  activeTab: string;
  updatedAt: string;
}

export interface PendingSyncItem {
  id?: number;
  userEmail: string;
  endpoint: string;
  method: 'POST' | 'PATCH' | 'DELETE';
  body?: unknown;
  createdAt: string;
}

let dbPromise: Promise<IDBDatabase | null> | null = null;

function openDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === 'undefined') {
    return Promise.resolve(null);
  }
  if (!dbPromise) {
    dbPromise = new Promise((resolve) => {
      try {
        const req = indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(STORE_KV)) {
            db.createObjectStore(STORE_KV);
          }
          if (!db.objectStoreNames.contains(STORE_SESSION)) {
            db.createObjectStore(STORE_SESSION);
          }
          if (!db.objectStoreNames.contains(STORE_SYNC_QUEUE)) {
            db.createObjectStore(STORE_SYNC_QUEUE, { keyPath: 'id', autoIncrement: true });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch {
        resolve(null);
      }
    });
  }
  return dbPromise;
}

async function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  const db = await openDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readonly');
      const req = tx.objectStore(storeName).get(key);
      req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function idbSet<T>(storeName: string, key: string, value: T): Promise<boolean> {
  const db = await openDb();
  if (!db) return false;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readwrite');
      tx.objectStore(storeName).put(value, key);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => resolve(false);
    } catch {
      resolve(false);
    }
  });
}

async function idbDelete(storeName: string, key: string): Promise<void> {
  const db = await openDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(storeName, 'readwrite');
      tx.objectStore(storeName).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function loadRootStoreFromIdb<T>(): Promise<T | null> {
  const fromIdb = await idbGet<T>(STORE_KV, 'root_store');
  if (fromIdb) return fromIdb;

  // Migrate any existing pre-IndexedDB localStorage data seamlessly
  try {
    const legacyRaw = localStorage.getItem(LEGACY_LOCALSTORAGE_KEY);
    if (legacyRaw) {
      const parsed = JSON.parse(legacyRaw) as T;
      await idbSet(STORE_KV, 'root_store', parsed);
      return parsed;
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

export async function saveRootStoreToIdb<T>(store: T): Promise<void> {
  const ok = await idbSet(STORE_KV, 'root_store', store);
  if (!ok) {
    try {
      localStorage.setItem(LEGACY_LOCALSTORAGE_KEY, JSON.stringify(store));
    } catch {
      // ignore quota errors
    }
  }
}

export async function getSessionContinuity(): Promise<SessionContinuityRecord | null> {
  const fromIdb = await idbGet<SessionContinuityRecord>(STORE_SESSION, 'continuity');
  if (fromIdb && fromIdb.user && fromIdb.mode) {
    return fromIdb;
  }
  try {
    const raw = localStorage.getItem(CONTINUITY_FALLBACK_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as SessionContinuityRecord;
      if (parsed && parsed.user && parsed.mode) {
        return parsed;
      }
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

export async function saveSessionContinuity(record: SessionContinuityRecord): Promise<void> {
  await idbSet(STORE_SESSION, 'continuity', record);
  try {
    localStorage.setItem(CONTINUITY_FALLBACK_KEY, JSON.stringify(record));
  } catch {
    // ignore storage errors
  }
}

export async function updateSavedActiveTab(activeTab: string): Promise<void> {
  const current = await getSessionContinuity();
  if (!current) return;
  await saveSessionContinuity({
    ...current,
    activeTab,
    updatedAt: new Date().toISOString(),
  });
}

export async function clearSessionContinuity(): Promise<void> {
  await idbDelete(STORE_SESSION, 'continuity');
  try {
    localStorage.removeItem(CONTINUITY_FALLBACK_KEY);
  } catch {
    // ignore storage errors
  }
}

export async function enqueuePendingSync(item: Omit<PendingSyncItem, 'id'>): Promise<void> {
  const db = await openDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(STORE_SYNC_QUEUE, 'readwrite');
      tx.objectStore(STORE_SYNC_QUEUE).add(item);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function getPendingSyncItems(userEmail: string): Promise<PendingSyncItem[]> {
  const db = await openDb();
  if (!db) return [];
  const normalized = userEmail.trim().toLowerCase();
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_SYNC_QUEUE, 'readonly');
      const req = tx.objectStore(STORE_SYNC_QUEUE).getAll();
      req.onsuccess = () => {
        const all = (req.result as PendingSyncItem[] | undefined) || [];
        resolve(all.filter((item) => item.userEmail === normalized));
      };
      req.onerror = () => resolve([]);
    } catch {
      resolve([]);
    }
  });
}

export async function removePendingSyncItem(id: number): Promise<void> {
  const db = await openDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(STORE_SYNC_QUEUE, 'readwrite');
      tx.objectStore(STORE_SYNC_QUEUE).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}
