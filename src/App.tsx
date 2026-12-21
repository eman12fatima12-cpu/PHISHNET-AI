import { useEffect, useState } from 'react';
import { AuthScreen } from './components/AuthScreen';
import { DashboardShell, type DashboardTab } from './components/DashboardShell';
import { LandingPage } from './components/LandingPage';
import type { ThemeMode } from './components/ThemeToggle';
import type { UserProfile } from './types/phishnet';
import { apiRequest, flushOfflineSyncQueue, isStaticOrOfflineHost } from './utils/api';
import {
  clearSessionContinuity,
  getSessionContinuity,
  saveSessionContinuity,
} from './utils/offlineDb';
import { mirrorUserToOfflineStore } from './utils/offlineEngine';

const THEME_STORAGE_KEY = 'phishnet-theme';

const VALID_TABS = new Set<DashboardTab>([
  'overview',
  'analytics',
  'email',
  'url',
  'website',
  'message',
  'intelligence',
  'simulation',
  'awareness',
  'history',
  'reports',
  'settings',
]);

function toValidTab(tab?: string | null): DashboardTab {
  if (tab && VALID_TABS.has(tab as DashboardTab)) {
    return tab as DashboardTab;
  }
  return 'overview';
}

function getInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage errors
  }
  if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)').matches) {
    return 'light';
  }
  return 'dark';
}

function isStandaloneAppMode(): boolean {
  if (typeof window === 'undefined') return false;
  return (
    window.matchMedia('(display-mode: standalone)').matches ||
    (window.navigator as Navigator & { standalone?: boolean }).standalone === true
  );
}

export default function App() {
  const [view, setView] = useState<'landing' | 'auth' | 'dashboard'>('landing');
  const [authMode, setAuthMode] = useState<'login' | 'register'>('register');
  // Server Bearer token stays strictly in React memory (never persisted in Web Storage / IndexedDB)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [launchingApp, setLaunchingApp] = useState(false);
  const [restoringSession, setRestoringSession] = useState(true);

  useEffect(() => {
    const isDark = theme === 'dark';
    document.documentElement.classList.toggle('dark', isDark);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', isDark ? '#070B14' : '#f8fafc');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // Restore active session & last workspace tab across refreshes and offline relaunches
  useEffect(() => {
    let cancelled = false;

    async function restoreWorkspaceSession() {
      try {
        const continuity = await getSessionContinuity();
        const savedTab = toValidTab(continuity?.activeTab);

        if (
          continuity &&
          (continuity.mode === 'offline-quick' || continuity.mode === 'offline-account')
        ) {
          await mirrorUserToOfflineStore(continuity.user);
          if (!cancelled) {
            setAuthToken(`offline:${continuity.user.email}`);
            setUser(continuity.user);
            setActiveTab(savedTab);
            setView('dashboard');
          }
          return;
        }

        if (!isStaticOrOfflineHost()) {
          try {
            const res = await fetch('/api/auth/session', {
              credentials: 'same-origin',
              headers: { 'X-Requested-With': 'PHISHNET-AI' },
            });

            if (res.ok) {
              const contentType = res.headers.get('content-type') || '';
              if (contentType.includes('application/json')) {
                const data = (await res.json().catch(() => null)) as {
                  authenticated?: boolean;
                  token?: string | null;
                  user?: UserProfile | null;
                } | null;

                if (data?.authenticated && data.token && data.user) {
                  await mirrorUserToOfflineStore(data.user);
                  await saveSessionContinuity({
                    mode: 'server',
                    email: data.user.email,
                    user: data.user,
                    activeTab: savedTab,
                    updatedAt: new Date().toISOString(),
                  });
                  if (!cancelled) {
                    setAuthToken(data.token);
                    setUser(data.user);
                    setActiveTab(savedTab);
                    setView('dashboard');
                  }
                  void flushOfflineSyncQueue(data.token, data.user.email);
                  return;
                }

                if (continuity?.mode === 'server') {
                  await clearSessionContinuity();
                }
              }
            } else if (continuity?.mode === 'server') {
              // Transient server / gateway error -> continue offline seamlessly
              await mirrorUserToOfflineStore(continuity.user);
              if (!cancelled) {
                setAuthToken(`offline:${continuity.user.email}`);
                setUser(continuity.user);
                setActiveTab(savedTab);
                setView('dashboard');
              }
              return;
            }
          } catch {
            // Network unavailable -> keep server user's workspace running seamlessly offline
            if (continuity?.mode === 'server') {
              await mirrorUserToOfflineStore(continuity.user);
              if (!cancelled) {
                setAuthToken(`offline:${continuity.user.email}`);
                setUser(continuity.user);
                setActiveTab(savedTab);
                setView('dashboard');
              }
              return;
            }
          }
        } else if (continuity) {
          // Offline / static PWA launch with existing continuity record
          await mirrorUserToOfflineStore(continuity.user);
          if (!cancelled) {
            setAuthToken(`offline:${continuity.user.email}`);
            setUser(continuity.user);
            setActiveTab(savedTab);
            setView('dashboard');
          }
          return;
        }

        if (!cancelled && isStandaloneAppMode()) {
          await handleLaunchQuickApp();
        }
      } finally {
        if (!cancelled) {
          setRestoringSession(false);
        }
      }
    }

    void restoreWorkspaceSession();
    return () => {
      cancelled = true;
    };
  }, []);

  // Automatically upgrade offline fallback session back to server token & flush queued actions when online returns
  useEffect(() => {
    if (!user || view !== 'dashboard') return;

    async function handleConnectivityRestored() {
      if (isStaticOrOfflineHost()) return;
      const continuity = await getSessionContinuity();
      if (!continuity || continuity.mode !== 'server') return;

      if (authToken && !authToken.startsWith('offline:')) {
        await flushOfflineSyncQueue(authToken, user!.email);
        return;
      }

      try {
        const res = await fetch('/api/auth/session', {
          credentials: 'same-origin',
          headers: { 'X-Requested-With': 'PHISHNET-AI' },
        });
        if (!res.ok) return;
        const data = (await res.json().catch(() => null)) as {
          authenticated?: boolean;
          token?: string | null;
          user?: UserProfile | null;
        } | null;
        if (data?.authenticated && data.token && data.user) {
          setAuthToken(data.token);
          setUser(data.user);
          await flushOfflineSyncQueue(data.token, data.user.email);
        }
      } catch {
        // remain in offline mode cleanly until server responds
      }
    }

    window.addEventListener('online', handleConnectivityRestored);
    return () => window.removeEventListener('online', handleConnectivityRestored);
  }, [authToken, user, view]);

  function toggleTheme() {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }

  function handleOpenAuth(mode: 'login' | 'register') {
    setAuthMode(mode);
    setView('auth');
  }

  function handleAuthenticated(token: string, profile: UserProfile) {
    const mode = token.startsWith('offline:')
      ? profile.email === 'analyst@offline.local'
        ? 'offline-quick'
        : 'offline-account'
      : 'server';
    setAuthToken(token);
    setUser(profile);
    setView('dashboard');
    void mirrorUserToOfflineStore(profile);
    void saveSessionContinuity({
      mode,
      email: profile.email,
      user: profile,
      activeTab,
      updatedAt: new Date().toISOString(),
    });
    if (mode === 'server') {
      void flushOfflineSyncQueue(token, profile.email);
    }
  }

  async function handleLaunchQuickApp() {
    if (launchingApp) return;
    setLaunchingApp(true);
    try {
      const res = await apiRequest<{ token: string; user: UserProfile }>('/api/auth/offline-quick', {
        method: 'POST',
      });
      setAuthToken(res.token);
      setUser(res.user);
      setView('dashboard');
      await saveSessionContinuity({
        mode: 'offline-quick',
        email: res.user.email,
        user: res.user,
        activeTab,
        updatedAt: new Date().toISOString(),
      });
    } catch {
      setAuthMode('login');
      setView('auth');
    } finally {
      setLaunchingApp(false);
    }
  }

  function handleUserUpdated(updatedProfile: UserProfile) {
    setUser(updatedProfile);
    void mirrorUserToOfflineStore(updatedProfile);
    void getSessionContinuity().then((existing) => {
      if (!existing) return;
      return saveSessionContinuity({
        ...existing,
        email: updatedProfile.email,
        user: updatedProfile,
        updatedAt: new Date().toISOString(),
      });
    });
  }

  function handleSignOut() {
    setAuthToken(null);
    setUser(null);
    setActiveTab('overview');
    setView('landing');
    void clearSessionContinuity();
    if (!isStaticOrOfflineHost()) {
      void fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Requested-With': 'PHISHNET-AI' },
      }).catch(() => null);
    }
  }

  if (restoringSession) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100 flex items-center justify-center p-6">
        <div className="glass-surface rounded-2xl px-6 py-5 text-center space-y-2 border border-slate-200 dark:border-slate-800">
          <div className="text-sm font-semibold tracking-tight">PHISHNET AI</div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Restoring encrypted workspace session...
          </div>
        </div>
      </div>
    );
  }

  if (view === 'dashboard' && authToken && user) {
    return (
      <DashboardShell
        token={authToken}
        user={user}
        theme={theme}
        initialTab={activeTab}
        onTabChange={setActiveTab}
        onToggleTheme={toggleTheme}
        onUserUpdated={handleUserUpdated}
        onSignOut={handleSignOut}
      />
    );
  }

  if (view === 'auth') {
    return (
      <AuthScreen
        initialMode={authMode}
        theme={theme}
        onToggleTheme={toggleTheme}
        onBack={() => setView('landing')}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <LandingPage
      theme={theme}
      onToggleTheme={toggleTheme}
      onOpenAuth={handleOpenAuth}
      onLaunchApp={handleLaunchQuickApp}
    />
  );
}
