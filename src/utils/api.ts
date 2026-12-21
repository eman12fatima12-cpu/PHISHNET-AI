import type {
  AwarenessProgressItem,
  HistoryRecord,
  SecurityReportRecord,
  SimulationAttemptRecord,
} from '../types/phishnet';
import {
  enqueuePendingSync,
  getPendingSyncItems,
  getSessionContinuity,
  removePendingSyncItem,
} from './offlineDb';
import {
  handleOfflineApiRequest,
  mirrorUserToOfflineStore,
  mirrorWorkspaceSliceToOfflineStore,
} from './offlineEngine';

const SYNCABLE_MUTATION_PATHS = new Set([
  '/api/analyze/email',
  '/api/analyze/email/batch',
  '/api/analyze/url',
  '/api/analyze/url/batch',
  '/api/analyze/website',
  '/api/analyze/message',
  '/api/simulations/attempt',
  '/api/awareness/progress',
  '/api/reports/generate',
  '/api/auth/profile',
]);

export function isStaticOrOfflineHost(token?: string | null): boolean {
  if (typeof window === 'undefined') return false;
  if (!navigator.onLine) return true;
  if (token && token.startsWith('offline:')) return true;
  const host = window.location.hostname.toLowerCase();
  if (host.endsWith('.github.io') || host.endsWith('.gitlab.io')) {
    return true;
  }
  return false;
}

async function runOfflineWithQueue<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    token?: string | null;
    body?: unknown;
  },
  allowQueue: boolean
): Promise<T> {
  const result = await handleOfflineApiRequest<T>(path, options);
  const method = (options.method || 'GET').toUpperCase();
  const pathname = new URL(path, 'https://phishnet.local').pathname;

  if (
    allowQueue &&
    (method === 'POST' || method === 'PATCH' || method === 'DELETE') &&
    SYNCABLE_MUTATION_PATHS.has(pathname)
  ) {
    try {
      const continuity = await getSessionContinuity();
      if (continuity && continuity.mode === 'server' && continuity.email) {
        await enqueuePendingSync({
          userEmail: continuity.email.toLowerCase(),
          endpoint: path,
          method: method as 'POST' | 'PATCH' | 'DELETE',
          body: options.body,
          createdAt: new Date().toISOString(),
        });
      }
    } catch {
      // ignore queue errors
    }
  }

  return result;
}

async function mirrorOnlineResponse(
  path: string,
  method: string,
  data: unknown
): Promise<void> {
  if (!data || typeof data !== 'object') return;
  try {
    const continuity = await getSessionContinuity();
    if (!continuity || continuity.mode !== 'server' || !continuity.email) return;

    const pathname = new URL(path, 'https://phishnet.local').pathname;
    const recordData = data as Record<string, unknown>;

    if (pathname === '/api/auth/profile' && recordData.user) {
      await mirrorUserToOfflineStore(recordData.user as typeof continuity.user);
      return;
    }

    if (pathname === '/api/dashboard/overview' && Array.isArray(recordData.recentHistory)) {
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        history: recordData.recentHistory as HistoryRecord[],
      });
      return;
    }

    if (pathname === '/api/history' && method === 'GET' && Array.isArray(recordData.records)) {
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        history: recordData.records as HistoryRecord[],
      });
      return;
    }

    if (/^\/api\/history\/\d+\/detail$/.test(pathname) && recordData.record && (recordData.explanation || recordData.metadata)) {
      const rec = recordData.record as HistoryRecord;
      const meta =
        recordData.metadata && typeof recordData.metadata === 'object'
          ? (recordData.metadata as Record<string, unknown>)
          : {};
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        detail: {
          id: rec.id,
          data: { ...meta, explanation: recordData.explanation ?? null },
          historyRecord: rec,
        },
      });
      return;
    }

    if (pathname === '/api/reports' && Array.isArray(recordData.reports)) {
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        reports: recordData.reports as SecurityReportRecord[],
      });
      return;
    }

    if (pathname === '/api/reports/generate' && recordData.report) {
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        reports: [recordData.report as SecurityReportRecord],
      });
      return;
    }

    if (pathname === '/api/awareness/progress' && method === 'GET' && Array.isArray(recordData.progress)) {
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        awareness: recordData.progress as AwarenessProgressItem[],
      });
      return;
    }

    if (pathname === '/api/simulations/stats' && method === 'GET' && Array.isArray(recordData.attempts)) {
      await mirrorWorkspaceSliceToOfflineStore(continuity.email, {
        simulations: recordData.attempts as SimulationAttemptRecord[],
      });
    }
  } catch {
    // non-fatal mirror error
  }
}

export async function flushOfflineSyncQueue(token: string, userEmail: string): Promise<number> {
  if (!token || token.startsWith('offline:') || !userEmail) return 0;
  if (typeof navigator !== 'undefined' && !navigator.onLine) return 0;

  const items = await getPendingSyncItems(userEmail);
  if (items.length === 0) return 0;

  let synced = 0;
  for (const item of items) {
    try {
      const res = await fetch(item.endpoint, {
        method: item.method,
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'PHISHNET-AI',
          Authorization: `Bearer ${token}`,
        },
        body: item.body !== undefined ? JSON.stringify(item.body) : undefined,
      });

      if (res.ok) {
        if (item.id !== undefined) await removePendingSyncItem(item.id);
        synced++;
        continue;
      }

      // Discard permanent client validation errors (except auth/rate-limit) so queue never blocks
      if (res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 429) {
        if (item.id !== undefined) await removePendingSyncItem(item.id);
        continue;
      }

      break;
    } catch {
      break;
    }
  }

  return synced;
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    token?: string | null;
    body?: unknown;
  } = {}
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase() as 'GET' | 'POST' | 'PATCH' | 'DELETE';
  const offlineHost = isStaticOrOfflineHost(options.token);

  if (path === '/api/auth/offline-quick' || offlineHost) {
    const host = typeof window !== 'undefined' ? window.location.hostname.toLowerCase() : '';
    const isStatic = host.endsWith('.github.io') || host.endsWith('.gitlab.io');
    return runOfflineWithQueue<T>(path, options, !isStatic && path !== '/api/auth/offline-quick');
  }

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'PHISHNET-AI',
  };

  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }

  const isHeavyRoute = path.includes('/batch') || path.startsWith('/api/analyze/website');
  const timeoutMs = isHeavyRoute ? 18_000 : 12_000;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: controller?.signal,
    });
  } catch {
    // Network disconnected, timed out, or server unreachable -> fallback seamlessly to offline device engine
    return runOfflineWithQueue<T>(path, options, true);
  } finally {
    if (timer) clearTimeout(timer);
  }

  const contentType = response.headers.get('content-type') || '';

  // Static hosts (e.g., GitHub Pages) OR peak-traffic server status (429/502/503/504) -> run on-device ML seamlessly
  if (
    response.status === 405 ||
    response.status === 501 ||
    response.status === 429 ||
    response.status === 502 ||
    response.status === 503 ||
    response.status === 504 ||
    (response.status === 404 && !contentType.includes('application/json')) ||
    (response.ok && !contentType.includes('application/json'))
  ) {
    return runOfflineWithQueue<T>(path, options, true);
  }

  const data = await response.json().catch(() => null);
  if (data === null && !response.ok) {
    return runOfflineWithQueue<T>(path, options, true);
  }

  if (!response.ok) {
    const message = typeof data?.error === 'string' ? data.error : `Request failed (${response.status})`;
    throw new Error(message);
  }

  void mirrorOnlineResponse(path, method, data);
  return data as T;
}
