import { Suspense, lazy, useEffect, useState } from 'react';
import {
  BarChart3,
  BrainCircuit,
  Crosshair,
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
  X,
} from 'lucide-react';
import type { UserProfile } from '../types/phishnet';
import { updateSavedActiveTab } from '../utils/offlineDb';
import { PhishNetLogo } from './PhishNetLogo';
import { OfflineIndicator, PWAInstallBanner, PWAInstallButton } from './PWAInstallButton';
import { ThemeToggle, type ThemeMode } from './ThemeToggle';

const AnalyticsView = lazy(() => import('./views/AnalyticsView').then((m) => ({ default: m.AnalyticsView })));
const EmailScannerView = lazy(() => import('./views/EmailScannerView').then((m) => ({ default: m.EmailScannerView })));
const HistoryView = lazy(() => import('./views/HistoryView').then((m) => ({ default: m.HistoryView })));
const MessageScannerView = lazy(() => import('./views/MessageScannerView').then((m) => ({ default: m.MessageScannerView })));
const OverviewView = lazy(() => import('./views/OverviewView').then((m) => ({ default: m.OverviewView })));
const PhishingSimulationView = lazy(() => import('./views/PhishingSimulationView').then((m) => ({ default: m.PhishingSimulationView })));
const ReportsView = lazy(() => import('./views/ReportsView').then((m) => ({ default: m.ReportsView })));
const SecurityAwarenessView = lazy(() => import('./views/SecurityAwarenessView').then((m) => ({ default: m.SecurityAwarenessView })));
const SettingsView = lazy(() => import('./views/SettingsView').then((m) => ({ default: m.SettingsView })));
const ThreatIntelligenceView = lazy(() => import('./views/ThreatIntelligenceView').then((m) => ({ default: m.ThreatIntelligenceView })));
const UrlAnalyzerView = lazy(() => import('./views/UrlAnalyzerView').then((m) => ({ default: m.UrlAnalyzerView })));
const WebsiteDetectorView = lazy(() => import('./views/WebsiteDetectorView').then((m) => ({ default: m.WebsiteDetectorView })));

export type DashboardTab =
  | 'overview'
  | 'analytics'
  | 'email'
  | 'url'
  | 'website'
  | 'message'
  | 'intelligence'
  | 'simulation'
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
  { id: 'simulation', label: 'Phishing Simulator', Icon: Crosshair },
  { id: 'awareness', label: 'Security Awareness', Icon: GraduationCap },
  { id: 'history', label: 'Analysis History', Icon: History },
  { id: 'reports', label: 'Security Reports', Icon: FileText },
  { id: 'settings', label: 'Settings', Icon: Settings },
];

interface DashboardShellProps {
  token: string;
  user: UserProfile;
  theme: ThemeMode;
  initialTab?: DashboardTab;
  onTabChange?: (tab: DashboardTab) => void;
  onToggleTheme: () => void;
  onUserUpdated: (user: UserProfile) => void;
  onSignOut: () => void;
}

export function DashboardShell({
  token,
  user,
  theme,
  initialTab,
  onTabChange,
  onToggleTheme,
  onUserUpdated,
  onSignOut,
}: DashboardShellProps) {
  const [activeTab, setActiveTab] = useState<DashboardTab>(initialTab || 'overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [avatarFailed, setAvatarFailed] = useState(false);

  useEffect(() => {
    if (initialTab) {
      setActiveTab(initialTab);
    }
  }, [initialTab]);

  const activeNav = NAV_ITEMS.find((item) => item.id === activeTab) || NAV_ITEMS[0];

  function handleSelectTab(tab: DashboardTab) {
    setActiveTab(tab);
    setMobileNavOpen(false);
    onTabChange?.(tab);
    void updateSavedActiveTab(tab);
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#0A101E]">
        <div className="flex items-center px-5 py-4 border-b border-slate-200 dark:border-slate-800/80">
          <PhishNetLogo size="sm" showSubtitle />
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
                  src={`${import.meta.env.BASE_URL}src/assets/images/avatar_analyst_1796875921847.jpg`}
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
          <div className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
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
              <PhishNetLogo size="sm" />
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
              <div className="text-center text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                Developed by Eman Fatima, Isha Khalid, Irha Shoukat
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0 overflow-x-clip">
        <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800/80 bg-white/90 dark:bg-[#070B14]/90 backdrop-blur-md">
          <div className="px-3 sm:px-6 py-3 flex items-center justify-between gap-2 sm:gap-4">
            <div className="flex items-center gap-2 sm:gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileNavOpen(true)}
                aria-label="Open navigation menu"
                className="lg:hidden rounded-lg border border-slate-300 dark:border-slate-800 p-2 text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white cursor-pointer shrink-0"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 truncate">
                <span className="hidden sm:inline">Workspace</span>
                <span className="hidden sm:inline" aria-hidden="true">/</span>
                <span className="font-medium text-slate-900 dark:text-white truncate">{activeNav.label}</span>
              </div>
            </div>

            <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
              <PWAInstallButton variant="compact" />
              <ThemeToggle theme={theme} onToggle={onToggleTheme} compact />
              {activeTab !== 'email' && (
                <button
                  type="button"
                  onClick={() => handleSelectTab('email')}
                  className="rounded-lg bg-blue-600 px-3 sm:px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span className="hidden sm:inline">New Email Scan</span>
                  <span className="sm:hidden">Scan</span>
                </button>
              )}
            </div>
          </div>

          {/* Persistent Dashboard Header PWA Install Banner */}
          <PWAInstallBanner variant="dashboard" />
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">
          <Suspense
            fallback={
              <div className="glass-surface rounded-xl p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                Loading PHISHNET AI module...
              </div>
            }
          >
            {activeTab === 'overview' && (
              <OverviewView token={token} onNavigate={(tab) => handleSelectTab(tab as DashboardTab)} />
            )}
            {activeTab === 'analytics' && (
              <AnalyticsView token={token} onNavigate={(tab) => handleSelectTab(tab as DashboardTab)} />
            )}
            {activeTab === 'email' && <EmailScannerView token={token} user={user} />}
            {activeTab === 'url' && <UrlAnalyzerView token={token} user={user} />}
            {activeTab === 'website' && <WebsiteDetectorView token={token} user={user} />}
            {activeTab === 'message' && <MessageScannerView token={token} user={user} />}
            {activeTab === 'intelligence' && <ThreatIntelligenceView token={token} />}
            {activeTab === 'simulation' && <PhishingSimulationView token={token} />}
            {activeTab === 'awareness' && (
              <SecurityAwarenessView token={token} onNavigate={(tab) => handleSelectTab(tab as DashboardTab)} />
            )}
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
          </Suspense>
        </main>

        <footer className="border-t border-slate-200 dark:border-slate-800/80 px-6 pt-4 pb-24 lg:pb-4 text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center justify-between gap-3">
          <span>PHISHNET AI · Explainable Phishing &amp; Digital Threat Defense</span>
          <span>Project Team: Eman Fatima, Isha Khalid, Irha Shoukat</span>
        </footer>
      </div>

      {/* Native Mobile App Bottom Navigation Bar (< lg) */}
      <nav
        aria-label="Mobile app navigation"
        className="fixed bottom-0 inset-x-0 z-40 lg:hidden border-t border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#0A101E]/95 backdrop-blur-lg pb-[env(safe-area-inset-bottom)]"
      >
        <div className="grid grid-cols-5 h-16">
          <button
            type="button"
            onClick={() => handleSelectTab('overview')}
            className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium cursor-pointer ${
              activeTab === 'overview'
                ? 'text-blue-600 dark:text-cyan-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <LayoutDashboard className="h-4 w-4" aria-hidden="true" />
            <span>Home</span>
          </button>
          <button
            type="button"
            onClick={() => handleSelectTab('email')}
            className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium cursor-pointer ${
              activeTab === 'email' || activeTab === 'url' || activeTab === 'website' || activeTab === 'message'
                ? 'text-blue-600 dark:text-cyan-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <Mail className="h-4 w-4" aria-hidden="true" />
            <span>Scan</span>
          </button>
          <button
            type="button"
            onClick={() => handleSelectTab('simulation')}
            className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium cursor-pointer ${
              activeTab === 'simulation'
                ? 'text-blue-600 dark:text-cyan-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <Crosshair className="h-4 w-4" aria-hidden="true" />
            <span>Simulate</span>
          </button>
          <button
            type="button"
            onClick={() => handleSelectTab('analytics')}
            className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium cursor-pointer ${
              activeTab === 'analytics'
                ? 'text-blue-600 dark:text-cyan-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <BarChart3 className="h-4 w-4" aria-hidden="true" />
            <span>Trends</span>
          </button>
          <button
            type="button"
            onClick={() => setMobileNavOpen(true)}
            className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium cursor-pointer ${
              mobileNavOpen
                ? 'text-blue-600 dark:text-cyan-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            <Menu className="h-4 w-4" aria-hidden="true" />
            <span>All Tools</span>
          </button>
        </div>
      </nav>

      <OfflineIndicator />
    </div>
  );
}
