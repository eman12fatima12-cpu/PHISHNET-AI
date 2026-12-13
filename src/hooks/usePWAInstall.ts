import { useEffect, useMemo, useState } from 'react';

interface BeforeInstallPromptEvent extends Event {
  readonly platforms: string[];
  readonly userChoice: Promise<{
    outcome: 'accepted' | 'dismissed';
    platform: string;
  }>;
  prompt(): Promise<void>;
}

declare global {
  interface WindowEventMap {
    beforeinstallprompt: BeforeInstallPromptEvent;
  }
}

// Module-level store ensures early `beforeinstallprompt` events are never missed before React mounts
let capturedInstallPrompt: BeforeInstallPromptEvent | null = null;
const promptSubscribers = new Set<(prompt: BeforeInstallPromptEvent | null) => void>();

function notifyPromptSubscribers(next: BeforeInstallPromptEvent | null) {
  capturedInstallPrompt = next;
  promptSubscribers.forEach((cb) => cb(next));
}

if (typeof window !== 'undefined') {
  window.addEventListener('beforeinstallprompt', (e: BeforeInstallPromptEvent) => {
    e.preventDefault();
    notifyPromptSubscribers(e);
  });
  window.addEventListener('appinstalled', () => {
    notifyPromptSubscribers(null);
  });
}

export function useOnlineStatus(): boolean {
  const [isOnline, setIsOnline] = useState<boolean>(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );

  useEffect(() => {
    const handleOnline = () => setIsOnline(true);
    const handleOffline = () => setIsOnline(false);

    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, []);

  return isOnline;
}

export function usePWAInstall() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(
    () => capturedInstallPrompt
  );
  const [isInstalled, setIsInstalled] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return (
      window.matchMedia('(display-mode: standalone)').matches ||
      (window.navigator as Navigator & { standalone?: boolean }).standalone === true
    );
  });

  const [isIOS] = useState<boolean>(() => {
    if (typeof navigator === 'undefined') return false;
    return /iphone|ipad|ipod/i.test(navigator.userAgent);
  });

  const [isInIframe] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    try {
      return window.self !== window.top;
    } catch {
      return true;
    }
  });

  const [wantsInstallPrompt] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return new URLSearchParams(window.location.search).get('pwa-install') === '1';
  });

  const standaloneInstallUrl = useMemo(() => {
    if (typeof window === 'undefined') return '/?pwa-install=1';
    try {
      const url = new URL(window.location.href);
      url.searchParams.set('pwa-install', '1');
      return url.toString();
    } catch {
      return '/?pwa-install=1';
    }
  }, []);

  const [swReady, setSwReady] = useState<boolean>(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return false;
    return Boolean(navigator.serviceWorker.controller);
  });

  useEffect(() => {
    if (typeof window === 'undefined') return;

    const subscriber = (next: BeforeInstallPromptEvent | null) => {
      setDeferredPrompt(next);
    };
    promptSubscribers.add(subscriber);
    setDeferredPrompt(capturedInstallPrompt);

    let active = true;
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.ready
        .then(() => {
          if (active) setSwReady(true);
        })
        .catch(() => {
          // ignore service worker errors
        });
    }

    const handleControllerChange = () => {
      if (active) setSwReady(true);
    };

    const mediaQuery = window.matchMedia('(display-mode: standalone)');
    const handleDisplayMode = () => {
      setIsInstalled(
        mediaQuery.matches ||
          (window.navigator as Navigator & { standalone?: boolean }).standalone === true
      );
    };

    const handleAppInstalled = () => {
      notifyPromptSubscribers(null);
      setIsInstalled(true);
    };

    navigator.serviceWorker?.addEventListener('controllerchange', handleControllerChange);
    mediaQuery.addEventListener('change', handleDisplayMode);
    window.addEventListener('appinstalled', handleAppInstalled);

    return () => {
      active = false;
      promptSubscribers.delete(subscriber);
      navigator.serviceWorker?.removeEventListener('controllerchange', handleControllerChange);
      mediaQuery.removeEventListener('change', handleDisplayMode);
      window.removeEventListener('appinstalled', handleAppInstalled);
    };
  }, []);

  const promptInstall = async (): Promise<'accepted' | 'dismissed' | 'unavailable'> => {
    const promptEvent = deferredPrompt || capturedInstallPrompt;
    if (!promptEvent) return 'unavailable';
    await promptEvent.prompt();
    const { outcome } = await promptEvent.userChoice;
    if (outcome === 'accepted') {
      notifyPromptSubscribers(null);
    }
    return outcome;
  };

  return {
    canInstallNatively: Boolean(deferredPrompt || capturedInstallPrompt) && !isInstalled,
    isInstalled,
    isIOS,
    isInIframe,
    swReady,
    wantsInstallPrompt,
    standaloneInstallUrl,
    promptInstall,
  };
}
