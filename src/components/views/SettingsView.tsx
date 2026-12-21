import { useState } from 'react';
import { Lock, Palette, Settings, Smartphone, Terminal } from 'lucide-react';
import { useOnlineStatus } from '../../hooks/usePWAInstall';
import type { UserProfile } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { PWAInstallButton } from '../PWAInstallButton';
import { ThemeToggle, type ThemeMode } from '../ThemeToggle';

interface SettingsViewProps {
  token: string;
  user: UserProfile;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onUserUpdated: (user: UserProfile) => void;
}

export function SettingsView({ token, user, theme, onToggleTheme, onUserUpdated }: SettingsViewProps) {
  const isOnline = useOnlineStatus();
  const [fullName, setFullName] = useState(user.fullName);
  const [organization, setOrganization] = useState(user.organization);
  const [role, setRole] = useState(user.role);
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSavedMsg(null);
    setError(null);
    try {
      const res = await apiRequest<{ user: UserProfile }>('/api/auth/profile', {
        method: 'PATCH',
        token,
        body: { fullName, organization, role },
      });
      onUserUpdated(res.user);
      setSavedMsg('Profile settings saved to SQLite.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save settings.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Theme Appearance Card */}
        <div className="glass-surface rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-500/30">
              <Palette className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Workspace Theme Appearance
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Currently active: <span className="font-semibold capitalize">{theme} mode</span>. Switch anytime without losing state.
              </p>
            </div>
          </div>
          <ThemeToggle theme={theme} onToggle={onToggleTheme} />
        </div>

        {/* Offline PWA & Mobile Installation Card */}
        <div className="glass-surface rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30 shrink-0">
              <Smartphone className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Mobile App &amp; Offline Engine ({isOnline ? 'Online' : 'Offline Mode'})
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                All ML models and simulation drills run locally on-device after first visit to scale for 20,000+ users.
              </p>
            </div>
          </div>
          <PWAInstallButton />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 glass-surface rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30">
              <Settings className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">Analyst Profile Settings</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">Appears on generated PDF security audit reports.</p>
            </div>
          </div>

          <form onSubmit={handleSave} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="set-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email Address
              </label>
              <input
                id="set-email"
                type="email"
                disabled
                value={user.email}
                className="w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-[#070B14]/60 px-3.5 py-2 text-sm text-slate-500 dark:text-slate-400"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="set-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Full Name
              </label>
              <input
                id="set-name"
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="set-org" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Institution / Organization
              </label>
              <input
                id="set-org"
                type="text"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="set-role" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Role Title
              </label>
              <input
                id="set-role"
                type="text"
                value={role}
                onChange={(e) => setRole(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            {savedMsg && <div className="text-xs text-emerald-600 dark:text-emerald-400">{savedMsg}</div>}
            {error && <div className="text-xs text-rose-600 dark:text-rose-400">{error}</div>}

            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 cursor-pointer"
            >
              {saving ? 'Saving...' : 'Update Profile'}
            </button>
          </form>
        </div>

        {/* Security Safeguards Overview */}
        <div className="lg:col-span-6 glass-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <Lock className="h-4 w-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Active Defensive Safeguards
            </h3>
          </div>
          <ul className="space-y-2.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            <li className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 p-3">
              <strong className="text-slate-900 dark:text-white">Static &amp; Read-Only Analysis:</strong> Suspicious URLs are parsed structurally
              and checked via timeout-bounded read-only TLS handshakes without rendering pages or executing scripts.
            </li>
            <li className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 p-3">
              <strong className="text-slate-900 dark:text-white">SSRF &amp; Internal Network Guard:</strong> Private IPv4/IPv6 ranges, loopback
              hosts, and cloud metadata endpoints are blocked prior to any DNS or TLS inspection.
            </li>
            <li className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 p-3">
              <strong className="text-slate-900 dark:text-white">Credential &amp; Query Hygiene:</strong> Passwords use per-user salted scrypt
              hashes, sessions use HMAC-SHA256 Bearer tokens in memory, and all SQLite queries are parameterized.
            </li>
            <li className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 p-3">
              <strong className="text-slate-900 dark:text-white">Strict Upload Confinement:</strong> Email uploads accept plain-text `.txt` and
              `.eml` files up to 250 KB and strip control characters prior to NLP tokenization.
            </li>
          </ul>
        </div>
      </div>

      {/* VS Code & Architecture Documentation */}
      <div className="glass-surface rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2.5">
            <Terminal className="h-4 w-4 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              VS Code Execution &amp; Standalone Python Reference Guide
            </h3>
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Final Year Project · Eman Fatima, Isha Khalid, Irha Shoukat
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-900 p-4 space-y-2">
            <div className="font-semibold text-slate-800 dark:text-slate-200">Full-Stack Application (Port 3000)</div>
            <pre className="font-mono text-blue-700 dark:text-cyan-300 overflow-x-auto leading-relaxed">
{`npm install
npm run dev      # Express API + SQLite + Vite SPA
npm run lint     # TypeScript verification
npm run build    # Production bundle`}
            </pre>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-900 p-4 space-y-2">
            <div className="font-semibold text-slate-800 dark:text-slate-200">Python FastAPI + Scikit-learn Reference (python_backend/)</div>
            <pre className="font-mono text-blue-700 dark:text-cyan-300 overflow-x-auto leading-relaxed">
{`cd python_backend
python -m venv .venv
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000`}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
