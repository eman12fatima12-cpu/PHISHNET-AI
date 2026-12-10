import { useState } from 'react';
import {
  BarChart3,
  BrainCircuit,
  FileText,
  Globe,
  GraduationCap,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Mail,
  Menu,
  MessageSquareWarning,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import type { UserProfile } from '../types/phishnet';
import { ThemeToggle, type ThemeMode } from './ThemeToggle';
import { AnalyticsView } from './views/AnalyticsView';
import { EmailScannerView } from './views/EmailScannerView';
import { HistoryView } from './views/HistoryView';
import { MessageScannerView } from './views/MessageScannerView';
import { OverviewView } from './views/OverviewView';
import { ReportsView } from './views/ReportsView';
import { SecurityAwarenessView } from './views/SecurityAwarenessView';
import { SettingsView } from './views/SettingsView';
import { ThreatIntelligenceView } from './views/ThreatIntelligenceView';
import { UrlAnalyzerView } from './views/UrlAnalyzerView';
import { WebsiteDetectorView } from './views/WebsiteDetectorView';

export type DashboardTab =
  | 'overview'
  | 'analytics'
  | 'email'
  | 'url'
  | 'website'
  | 'message'
  | 'intelligence'
  | 'awareness'
  | 'history'
  | 'reports'
  | 'settings';

const NAV_ITEMS: Array<{ id: DashboardTab; label: string; Icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', Icon: LayoutDashboard },
  { id: 'analytics', label: 'Threat Analytics', Icon: BarChart3 },
  { id: 'email', label: 'Email Scanner', Icon: Mail },
  { id: 'url', label: 'URL Analyzer', Icon: Link2 },
  { id: 'website', label: 'Website Detector', Icon: Globe },
  { id: 'message', label: 'Message Scanner', Icon: MessageSquareWarning },
  { id: 'intelligence', label: 'AI Threat Intelligence', Icon: BrainCircuit },
  { id: 'awareness', label: 'Security Awareness', Icon: GraduationCap },
  { id: 'history', label: 'Analysis History', Icon: History },
  { id: 'reports', label: 'Security Reports', Icon: FileText },
  { id: 'settings', label: 'Settings', Icon: Settings },
];

interface DashboardShellProps {
  token: string;
  user: UserProfile;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onUserUpdated: (user: UserProfile) => void;
  onSignOut: () => void;
}

export function DashboardShell({
  token,
  user,
  theme,
  onToggleTheme,
  onUserUpdated,
  onSignOut,
}: DashboardShellProps) {
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [avatarFailed, setAvatarFailed] = useState(false);

  const activeNav = NAV_ITEMS.find((item) => item.id === activeTab) || NAV_ITEMS[0];

  function handleSelectTab(tab: DashboardTab) {
    setActiveTab(tab);
    setMobileNavOpen(false);
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#0A101E]">
        <div className="flex items-center gap-2.5 px-5 py-5 border-b border-slate-200 dark:border-slate-800/80">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600/15 dark:bg-blue-600/20 border border-blue-500/30 dark:border-blue-500/40">
            <Shield className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
          </div>
          <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-white">
            PHISHNET AI
          </span>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1" aria-label="Dashboard modules">
          {NAV_ITEMS.map(({ id, label, Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => handleSelectTab(id)}
                className={`w-full flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-600/15 text-blue-700 dark:text-white border border-blue-200 dark:border-blue-500/30'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/40 hover:text-slate-900 dark:hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? 'text-blue-600 dark:text-cyan-400' : 'text-slate-400 dark:text-slate-500'
                  }`}
                  aria-hidden="true"
                />
                <span className="truncate">{label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 dark:border-slate-800/80 p-4 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              {!avatarFailed ? (
                <img
                  src="/src/assets/images/avatar_analyst_1796875921847.jpg"
                  alt={user.fullName}
                  referrerPolicy="no-referrer"
                  onError={() => setAvatarFailed(true)}
                  className="h-8 w-8 rounded-full object-cover border border-slate-300 dark:border-slate-700 shrink-0"
                />
              ) : (
                <div className="flex h-8 w-8 items-center justify-center rounded-full bg-blue-600/15 text-xs font-semibold text-blue-700 dark:text-blue-300 shrink-0">
                  {user.fullName.slice(0, 2).toUpperCase()}
                </div>
              )}
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-900 dark:text-slate-200 truncate">{user.fullName}</div>
                <div className="text-[11px] text-slate-500 truncate">{user.role}</div>
              </div>
            </div>

            <button
              type="button"
              onClick={onSignOut}
              aria-label="Sign out"
              title="Sign out"
              className="rounded-lg p-2 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer shrink-0"
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-slate-500 leading-relaxed">
            Developed by Eman Fatima, Isha Khalid, Irha Shoukat
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileNavOpen(false)} />
          <div className="relative z-10 w-64 bg-white dark:bg-[#0A101E] border-r border-slate-200 dark:border-slate-800 flex flex-col">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <span className="font-display text-base font-bold text-slate-900 dark:text-white">PHISHNET AI</span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
              {NAV_ITEMS.map(({ id, label, Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => handleSelectTab(id)}
                  className={`w-full flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-xs font-medium cursor-pointer ${
                    activeTab === id
                      ? 'bg-blue-50 dark:bg-blue-600/15 text-blue-700 dark:text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{label}</span>
                </button>
              ))}
            </nav>
            <div className="border-t border-slate-200 dark:border-slate-800 p-4 space-y-2">
              <button
                type="button"
                onClick={onSignOut}
                className="w-full flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 py-2 text-xs text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                Sign Out
              </button>
              <div className="text-center text-[11px] text-slate-500 leading-relaxed">
                Developed by Eman Fatima, Isha Khalid, Irha Shoukat
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800/80 bg-white/90 dark:bg-[#070B14]/90 backdrop-blur-md px-6 py-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden rounded-lg border border-slate-300 dark:border-slate-800 p-2 text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 truncate">
              <span>Workspace</span>
              <span aria-hidden="true">/</span>
              <span className="font-medium text-slate-900 dark:text-white truncate">{activeNav.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <ThemeToggle theme={theme} onToggle={onToggleTheme} />
            {activeTab !== 'email' && (
              <button
                type="button"
                onClick={() => setActiveTab('email')}
                className="rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                New Email Scan
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-6 max-w-7xl w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView token={token} onNavigate={(tab) => setActiveTab(tab as DashboardTab)} />
          )}
          {activeTab === 'analytics' && (
            <AnalyticsView token={token} onNavigate={(tab) => setActiveTab(tab as DashboardTab)} />
          )}
          {activeTab === 'email' && <EmailScannerView token={token} user={user} />}
          {activeTab === 'url' && <UrlAnalyzerView token={token} user={user} />}
          {activeTab === 'website' && <WebsiteDetectorView token={token} user={user} />}
          {activeTab === 'message' && <MessageScannerView token={token} user={user} />}
          {activeTab === 'intelligence' && <ThreatIntelligenceView token={token} />}
          {activeTab === 'awareness' && <SecurityAwarenessView token={token} />}
          {activeTab === 'history' && <HistoryView token={token} user={user} />}
          {activeTab === 'reports' && <ReportsView token={token} user={user} />}
          {activeTab === 'settings' && (
            <SettingsView
              token={token}
              user={user}
              theme={theme}
              onToggleTheme={onToggleTheme}
              onUserUpdated={onUserUpdated}
            />
          )}
        </main>

        <footer className="border-t border-slate-200 dark:border-slate-800/80 px-6 py-4 text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-3">
          <span>PHISHNET AI · Explainable Phishing &amp; Digital Threat Defense</span>
          <span>Project Team: Eman Fatima, Isha Khalid, Irha Shoukat</span>
        </footer>
      </div>
    </div>
  );
}
