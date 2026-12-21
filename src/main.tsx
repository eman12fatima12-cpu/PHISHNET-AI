import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import './index.css';

if (typeof window !== 'undefined' && 'serviceWorker' in navigator) {
  if (import.meta.env.BASE_URL === '/') {
    navigator.serviceWorker
      .getRegistrations()
      .then((registrations) => {
        for (const reg of registrations) {
          if (reg.scope.includes('/PHISHNET-AI')) {
            reg.unregister().catch(() => {});
          }
        }
      })
      .catch(() => {});
  }

  registerSW({
    immediate: true,
    onOfflineReady() {
      // Cached shell and ML weights are ready for offline execution
    },
  });
}

createRoot(document.getElementById('root')!).render(
  <ErrorBoundary>
    <App />
  </ErrorBoundary>
);
