import { useEffect, useState } from 'react';
import { AuthScreen } from './components/AuthScreen';
import { DashboardShell } from './components/DashboardShell';
import { LandingPage } from './components/LandingPage';
import type { ThemeMode } from './components/ThemeToggle';
import type { UserProfile } from './types/phishnet';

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

export default function App() {
  const [view, setView] = useState<'landing' | 'auth' | 'dashboard'>('landing');
  const [authMode, setAuthMode] = useState<'login' | 'register'>('register');
  // Bearer token kept strictly in React memory (never localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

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

  return <LandingPage theme={theme} onToggleTheme={toggleTheme} onOpenAuth={handleOpenAuth} />;
}
