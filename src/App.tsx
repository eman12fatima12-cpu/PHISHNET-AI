import { useEffect, useState } from 'react';
import { AuthScreen } from './components/AuthScreen';
import { DashboardShell } from './components/DashboardShell';
import { LandingPage } from './components/LandingPage';
import type { ThemeMode } from './components/ThemeToggle';
import type { UserProfile } from './types/phishnet';
import { apiRequest } from './utils/api';

const THEME_STORAGE_KEY = 'phishnet-theme';

function getInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage errors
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
  // Bearer token kept strictly in React memory (never localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [launchingApp, setLaunchingApp] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // When launched from an installed home-screen / desktop PWA icon, open directly into the App Workspace
  useEffect(() => {
    if (isStandaloneAppMode() && !authToken) {
      handleLaunchQuickApp();
    }
  }, []);

  function toggleTheme() {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }

  function handleOpenAuth(mode: 'login' | 'register') {
    setAuthMode(mode);
    setView('auth');
  }

  function handleAuthenticated(token: string, profile: UserProfile) {
    setAuthToken(token);
    setUser(profile);
    setView('dashboard');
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
    } catch {
      setAuthMode('login');
      setView('auth');
    } finally {
      setLaunchingApp(false);
    }
  }

  function handleSignOut() {
    setAuthToken(null);
    setUser(null);
    setView('landing');
  }

  if (view === 'dashboard' && authToken && user) {
    return (
      <DashboardShell
        token={authToken}
        user={user}
        theme={theme}
        onToggleTheme={toggleTheme}
        onUserUpdated={setUser}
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
