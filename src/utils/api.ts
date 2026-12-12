import { handleOfflineApiRequest } from './offlineEngine';

function isStaticOrOfflineHost(token?: string | null): boolean {
  if (typeof window === 'undefined') return false;
  if (!navigator.onLine) return true;
  if (token && token.startsWith('offline:')) return true;
  const host = window.location.hostname.toLowerCase();
  if (host.endsWith('.github.io') || host.endsWith('.gitlab.io')) {
    return true;
  }
  return false;
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    token?: string | null;
    body?: unknown;
  } = {}
): Promise<T> {
  if (path === '/api/auth/offline-quick' || isStaticOrOfflineHost(options.token)) {
    return handleOfflineApiRequest<T>(path, options);
  }

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };

  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }

  let response: Response;
  try {
    response = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    // Network disconnected or server unreachable -> fallback seamlessly to offline device engine
    return handleOfflineApiRequest<T>(path, options);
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
    return handleOfflineApiRequest<T>(path, options);
  }

  const data = await response.json().catch(() => null);
  if (data === null && !response.ok) {
    return handleOfflineApiRequest<T>(path, options);
  }

  if (!response.ok) {
    const message = typeof data?.error === 'string' ? data.error : `Request failed (${response.status})`;
    throw new Error(message);
  }

  return data as T;
}
