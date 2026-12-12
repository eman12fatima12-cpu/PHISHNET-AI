import { useEffect, useState } from 'react';
import { ArrowLeft, WifiOff } from 'lucide-react';
import type { UserProfile } from '../types/phishnet';
import { apiRequest } from '../utils/api';
import { PhishNetLogo } from './PhishNetLogo';
import { ThemeToggle, type ThemeMode } from './ThemeToggle';

interface AuthScreenProps {
  initialMode: 'login' | 'register';
  theme: ThemeMode;
  onToggleTheme: () => void;
  onBack: () => void;
  onAuthenticated: (token: string, user: UserProfile) => void;
}

export function AuthScreen({
  initialMode,
  theme,
  onToggleTheme,
  onBack,
  onAuthenticated,
}: AuthScreenProps) {
  const [mode, setMode] = useState<'login' | 'register'>(initialMode);
  const [hasUsers, setHasUsers] = useState<boolean | null>(null);
  const [fullName, setFullName] = useState('');
  const [organization, setOrganization] = useState('University InfoSec Lab');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<{ hasUsers: boolean }>('/api/health')
      .then((res) => {
        setHasUsers(res.hasUsers);
        if (!res.hasUsers) setMode('register');
      })
      .catch(() => setHasUsers(true));
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (mode === 'register') {
        const res = await apiRequest<{ token: string; user: UserProfile }>('/api/auth/register', {
          method: 'POST',
          body: { fullName, organization, email, password },
        });
        onAuthenticated(res.token, res.user);
      } else {
        const res = await apiRequest<{ token: string; user: UserProfile }>('/api/auth/login', {
          method: 'POST',
          body: { email, password },
        });
        onAuthenticated(res.token, res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  }

  async function handleQuickOfflineLaunch() {
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ token: string; user: UserProfile }>('/api/auth/offline-quick', {
        method: 'POST',
      });
      onAuthenticated(res.token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to initialize offline workspace.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100 flex flex-col justify-center px-6 py-12">
      <div className="mx-auto w-full max-w-md space-y-6">
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Back to Overview Page
          </button>
          <ThemeToggle theme={theme} onToggle={onToggleTheme} compact />
        </div>

        <div className="glass-surface rounded-xl p-7 space-y-6">
          <div className="space-y-3">
            <PhishNetLogo size="md" showSubtitle />
            <h1 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
              {mode === 'register' ? 'Create Security Analyst Account' : 'Sign In to Security Workspace'}
            </h1>
            {hasUsers === false && (
              <p className="text-xs text-cyan-700 dark:text-cyan-400 leading-relaxed">
                First-time setup: create your researcher account to initialize your local database, or launch instantly in Offline Device Mode below.
              </p>
            )}
          </div>

          <div className="grid grid-cols-2 gap-1 rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`rounded-md py-2 text-xs font-medium transition-colors cursor-pointer ${
                mode === 'login'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`rounded-md py-2 text-xs font-medium transition-colors cursor-pointer ${
                mode === 'register'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <>
                <div className="space-y-1.5">
                  <label htmlFor="auth-fullname" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Full Name
                  </label>
                  <input
                    id="auth-fullname"
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Eman Fatima"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="auth-org" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    University or Organization
                  </label>
                  <input
                    id="auth-org"
                    type="text"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="Department of Information Security"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
                  />
                </div>
              </>
            )}

            <div className="space-y-1.5">
              <label htmlFor="auth-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email Address
              </label>
              <input
                id="auth-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@university.edu"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="auth-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Password {mode === 'register' && <span className="text-slate-500">(min 8 characters)</span>}
              </label>
              <input
                id="auth-password"
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-lg bg-blue-600 py-2.5 text-sm font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors cursor-pointer"
            >
              {loading
                ? 'Authenticating...'
                : mode === 'register'
                  ? 'Initialize Workspace & Sign In'
                  : 'Sign In to Dashboard'}
            </button>
          </form>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-4 space-y-2.5">
            <button
              type="button"
              disabled={loading}
              onClick={handleQuickOfflineLaunch}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-cyan-500/10 py-2.5 px-4 text-xs font-semibold text-cyan-800 dark:text-cyan-300 hover:bg-cyan-100 dark:hover:bg-cyan-500/20 transition-colors cursor-pointer"
            >
              <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
              Launch Instant Offline Device Workspace
            </button>
            <p className="text-[11px] text-center text-slate-500 dark:text-slate-400">
              Runs 100% locally on your phone or browser—works offline after first visit with zero server bottlenecks.
            </p>
          </div>
        </div>

        <p className="text-center text-xs text-slate-500 dark:text-slate-400">
          PHISHNET AI · Developed by Eman Fatima, Isha Khalid, Irha Shoukat
        </p>
      </div>
    </div>
  );
}
