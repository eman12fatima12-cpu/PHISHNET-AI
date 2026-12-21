import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Check,
  Download,
  ExternalLink,
  MonitorSmartphone,
  RefreshCw,
  Share,
  Smartphone,
  WifiOff,
  X,
} from 'lucide-react';
import { useOnlineStatus, usePWAInstall } from '../hooks/usePWAInstall';

interface PWAInstallButtonProps {
  variant?: 'primary' | 'secondary' | 'compact';
  onLaunchApp?: () => void;
}

interface PWAInstallBannerProps {
  variant?: 'landing' | 'dashboard';
  onLaunchApp?: () => void;
}

function AppInstallGuideModal({
  open,
  onClose,
  isInIframe,
  isIOS,
  swReady,
  canInstallNatively,
  standaloneInstallUrl,
  onNativePrompt,
  onLaunchApp,
}: {
  open: boolean;
  onClose: () => void;
  isInIframe: boolean;
  isIOS: boolean;
  swReady: boolean;
  canInstallNatively: boolean;
  standaloneInstallUrl: string;
  onNativePrompt: () => Promise<void>;
  onLaunchApp?: () => void;
}) {
  if (!open || typeof document === 'undefined') return null;

  return createPortal(
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="pwa-install-dialog-title"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1424] p-6 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 text-white shrink-0">
              <MonitorSmartphone className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h3 id="pwa-install-dialog-title" className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Install PHISHNET AI as an App
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Installs natively on Windows, macOS, Android &amp; iOS — no HTML files saved.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close app install dialog"
            className="rounded-lg p-1 text-slate-500 hover:text-slate-900 dark:hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {canInstallNatively ? (
          <div className="space-y-3">
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Your browser is ready to install PHISHNET AI directly as a standalone offline application with its own desktop or home-screen icon.
            </p>
            <button
              type="button"
              onClick={onNativePrompt}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 py-2.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-500 transition-colors cursor-pointer"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              Install PHISHNET AI App Now
            </button>
          </div>
        ) : isInIframe ? (
          <div className="space-y-3">
            <div className="rounded-xl border border-cyan-500/30 bg-cyan-50 dark:bg-cyan-500/10 p-3.5 space-y-2.5">
              <div className="text-xs font-semibold text-cyan-900 dark:text-cyan-200">
                1. Open in a Direct Browser Tab
              </div>
              <p className="text-[11px] text-slate-700 dark:text-slate-300 leading-relaxed">
                Embedded preview frames restrict the browser&apos;s native App Installer prompt. Open PHISHNET AI in a standalone tab first, then click <strong>Install App</strong> or the address-bar install icon.
              </p>
              <a
                href={standaloneInstallUrl}
                target="_blank"
                rel="noopener noreferrer"
                onClick={onClose}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 transition-colors"
              >
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                Open &amp; Install App Window
              </a>
            </div>
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 p-3 text-[11px] text-slate-600 dark:text-slate-300 space-y-1.5">
              <div>
                <strong>Windows / macOS (Edge or Chrome):</strong> Look for the <strong>Install App</strong> icon in the address bar (or menu → <strong>Apps → Install this site as an app</strong>).
              </div>
              <div>
                <strong>Android:</strong> Tap menu (<strong>⋮</strong>) → <strong>Install app</strong> / <strong>Add to Home screen</strong>.
              </div>
              <div>
                <strong>iPhone / iPad Safari:</strong> Tap <strong>Share</strong> → <strong>Add to Home Screen</strong>.
              </div>
            </div>
          </div>
        ) : isIOS ? (
          <div className="space-y-3">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 p-3.5 space-y-2 text-xs text-slate-700 dark:text-slate-300">
              <div>
                1. Tap <Share className="inline h-3.5 w-3.5 text-cyan-500 mx-0.5" aria-hidden="true" /> <strong>Share</strong> in Safari&apos;s toolbar.
              </div>
              <div>
                2. Scroll down and tap <strong>Add to Home Screen</strong>.
              </div>
              <div>
                3. Tap <strong>Add</strong> — PHISHNET AI opens full-screen offline with no browser bar.
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 p-3.5 space-y-2 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
              <div>
                1. <strong>Chrome / Edge Desktop:</strong> Click the <strong>Install</strong> icon at the right side of the address bar, or open browser menu (<strong>⋮</strong>) → <strong>Cast, save, and share / Apps → Install PHISHNET AI</strong>.
              </div>
              <div>
                2. <strong>Android Chrome / Edge:</strong> Tap <strong>⋮ Menu</strong> → <strong>Install app</strong> or <strong>Add to Home screen</strong>.
              </div>
              <div>
                3. Launch PHISHNET AI directly from your desktop Start Menu, Dock, or phone Home Screen 100% offline.
              </div>
            </div>
            {swReady && (
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-cyan-500/10 py-2.5 text-xs font-semibold text-cyan-800 dark:text-cyan-300 hover:bg-cyan-100 dark:hover:bg-cyan-500/20 transition-colors cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Refresh Page to Trigger Native Install Prompt
              </button>
            )}
          </div>
        )}

        <div className="flex items-center gap-2 pt-1">
          {onLaunchApp && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onLaunchApp();
              }}
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Open Workspace
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="flex-1 rounded-lg bg-slate-900 dark:bg-slate-800 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:hover:bg-slate-700 cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
}

export function PWAInstallButton({ variant = 'secondary', onLaunchApp }: PWAInstallButtonProps) {
  const {
    canInstallNatively,
    isInstalled,
    isIOS,
    isInIframe,
    swReady,
    standaloneInstallUrl,
    promptInstall,
  } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  if (isInstalled) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-50 dark:bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 whitespace-nowrap shrink-0">
        <Check className="h-3.5 w-3.5" aria-hidden="true" />
        Installed App
      </span>
    );
  }

  async function handleInstallClick() {
    if (canInstallNatively) {
      const outcome = await promptInstall();
      if (outcome === 'accepted') return;
    }
    setShowGuide(true);
  }

  const buttonClasses =
    variant === 'primary'
      ? 'inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500 transition-colors cursor-pointer whitespace-nowrap shrink-0 shadow-sm'
      : variant === 'compact'
        ? 'inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-800 dark:text-cyan-300 hover:bg-cyan-100 dark:hover:bg-cyan-500/20 transition-colors cursor-pointer whitespace-nowrap shrink-0'
        : 'inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-50 dark:bg-cyan-500/10 px-4 py-2.5 text-xs font-semibold text-cyan-800 dark:text-cyan-300 hover:bg-cyan-100 dark:hover:bg-cyan-500/20 transition-colors cursor-pointer whitespace-nowrap shrink-0';

  return (
    <>
      <button type="button" onClick={handleInstallClick} className={buttonClasses}>
        <Download className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{canInstallNatively ? 'Install App (1-Click)' : 'Install App'}</span>
      </button>
      <AppInstallGuideModal
        open={showGuide}
        onClose={() => setShowGuide(false)}
        isInIframe={isInIframe}
        isIOS={isIOS}
        swReady={swReady}
        canInstallNatively={canInstallNatively}
        standaloneInstallUrl={standaloneInstallUrl}
        onLaunchApp={onLaunchApp}
        onNativePrompt={async () => {
          const res = await promptInstall();
          if (res === 'accepted') setShowGuide(false);
        }}
      />
    </>
  );
}

export function PWAInstallBanner({ variant = 'landing', onLaunchApp }: PWAInstallBannerProps) {
  const {
    canInstallNatively,
    isInstalled,
    isIOS,
    isInIframe,
    swReady,
    wantsInstallPrompt,
    standaloneInstallUrl,
    promptInstall,
  } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);
  const [autoOpenedForQuery, setAutoOpenedForQuery] = useState(false);

  useEffect(() => {
    if (variant !== 'landing' || !wantsInstallPrompt || isInstalled || isInIframe || autoOpenedForQuery) {
      return;
    }
    if (canInstallNatively) {
      setShowGuide(true);
      setAutoOpenedForQuery(true);
      return;
    }
    if (!swReady) {
      return;
    }
    const timer = window.setTimeout(() => {
      setShowGuide(true);
      setAutoOpenedForQuery(true);
    }, 1100);
    return () => window.clearTimeout(timer);
  }, [variant, wantsInstallPrompt, isInstalled, isInIframe, autoOpenedForQuery, canInstallNatively, swReady]);

  if (isInstalled) {
    return null;
  }

  async function handleInstantInstallClick() {
    if (canInstallNatively) {
      const outcome = await promptInstall();
      if (outcome === 'accepted') return;
    }
    setShowGuide(true);
  }

  if (variant === 'dashboard') {
    return (
      <>
        <div
          role="region"
          aria-label="Install PHISHNET AI App"
          className="border-t border-cyan-500/20 bg-gradient-to-r from-blue-600/10 via-cyan-500/10 to-blue-600/10 dark:from-blue-600/15 dark:via-cyan-500/15 dark:to-blue-600/15 px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-cyan-500/20 border border-cyan-500/35 shrink-0">
              <Smartphone className="h-3.5 w-3.5 text-cyan-700 dark:text-cyan-300" aria-hidden="true" />
            </div>
            <p className="text-xs text-slate-800 dark:text-slate-200 truncate sm:whitespace-normal">
              <strong className="font-semibold text-slate-900 dark:text-white">Install PHISHNET AI App</strong>
              <span className="hidden sm:inline text-slate-600 dark:text-slate-300">
                {' '}— {canInstallNatively
                  ? 'One click installs the standalone offline security app directly on your device.'
                  : 'Install as a native mobile/desktop app via your browser to run offline anytime.'}
              </span>
            </p>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {isInIframe && !canInstallNatively && (
              <a
                href={standaloneInstallUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white/80 dark:bg-[#0D1424]/80 px-2.5 py-1.5 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap"
              >
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
                <span className="hidden sm:inline">Open Full Tab</span>
                <span className="sm:hidden">Full Tab</span>
              </a>
            )}
            <button
              type="button"
              onClick={handleInstantInstallClick}
              className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-500 transition-colors shadow-sm cursor-pointer whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{canInstallNatively ? 'Install App (1-Click)' : 'Install App'}</span>
            </button>
          </div>
        </div>
        <AppInstallGuideModal
          open={showGuide}
          onClose={() => setShowGuide(false)}
          isInIframe={isInIframe}
          isIOS={isIOS}
          swReady={swReady}
          canInstallNatively={canInstallNatively}
          standaloneInstallUrl={standaloneInstallUrl}
          onLaunchApp={onLaunchApp}
          onNativePrompt={async () => {
            const res = await promptInstall();
            if (res === 'accepted') setShowGuide(false);
          }}
        />
      </>
    );
  }

  return (
    <>
      <section
        aria-label="Install PHISHNET AI Progressive Web App"
        className="border-b border-cyan-500/25 bg-gradient-to-r from-blue-600/12 via-cyan-500/12 to-indigo-600/12 dark:from-blue-600/20 dark:via-cyan-500/15 dark:to-indigo-600/20"
      >
        <div className="mx-auto max-w-7xl px-4 sm:px-6 py-3 flex flex-col md:flex-row md:items-center md:justify-between gap-3 md:gap-4">
          <div className="flex items-center gap-3 min-w-0 flex-1">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-600 to-cyan-500 text-white shadow-sm shrink-0">
              <Smartphone className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="text-xs sm:text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                {wantsInstallPrompt && canInstallNatively
                  ? 'Ready to Install — Pin PHISHNET AI App to Your Device'
                  : 'Install the PHISHNET AI Mobile & Desktop App — 100% Offline Ready'}
              </div>
              <p className="text-[11px] sm:text-xs text-slate-600 dark:text-slate-300 leading-snug">
                {canInstallNatively
                  ? 'Browser install prompt ready: click Install App now to save PHISHNET AI natively as a standalone app.'
                  : 'Installs directly as a native Windows, macOS, Android, or iOS app for offline scanning & simulations.'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 md:justify-end">
            {isInIframe && !canInstallNatively && (
              <a
                href={standaloneInstallUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white/90 dark:bg-[#0D1424]/90 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/50 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap"
              >
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Open Standalone Tab</span>
              </a>
            )}
            <button
              type="button"
              onClick={handleInstantInstallClick}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-500 transition-colors shadow-sm cursor-pointer whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{canInstallNatively ? 'Install App (1-Click)' : 'Install App'}</span>
            </button>
          </div>
        </div>
      </section>
      <AppInstallGuideModal
        open={showGuide}
        onClose={() => setShowGuide(false)}
        isInIframe={isInIframe}
        isIOS={isIOS}
        swReady={swReady}
        canInstallNatively={canInstallNatively}
        standaloneInstallUrl={standaloneInstallUrl}
        onLaunchApp={onLaunchApp}
        onNativePrompt={async () => {
          const res = await promptInstall();
          if (res === 'accepted') setShowGuide(false);
        }}
      />
    </>
  );
}

export function OfflineIndicator() {
  const isOnline = useOnlineStatus();

  if (isOnline) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-20 lg:bottom-4 left-4 right-4 sm:left-auto sm:right-4 sm:max-w-sm z-40 flex items-center gap-3 rounded-xl border border-amber-500/40 bg-amber-50/95 dark:bg-[#131C31]/95 px-4 py-3 shadow-lg backdrop-blur-md text-xs text-amber-900 dark:text-amber-200"
    >
      <WifiOff className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
      <div className="min-w-0">
        <div className="font-semibold">Offline Device Mode Active</div>
        <div className="text-[11px] text-amber-800/90 dark:text-amber-300/90">
          ML threat detection &amp; simulation training continue on-device using cached models.
        </div>
      </div>
    </div>
  );
}
