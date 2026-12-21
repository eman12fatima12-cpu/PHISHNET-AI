import { Moon, Sun } from 'lucide-react';

export type ThemeMode = 'dark' | 'light';

interface ThemeToggleProps {
  theme: ThemeMode;
  onToggle: () => void;
  compact?: boolean;
}

export function ThemeToggle({ theme, onToggle, compact = false }: ThemeToggleProps) {
  const isDark = theme === 'dark';

  function handleSelect(target: ThemeMode) {
    if (target !== theme) {
      onToggle();
    }
  }

  return (
    <div
      role="group"
      aria-label="Theme mode"
      className="inline-flex items-center rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-900/90 p-0.5 shrink-0"
    >
      <button
        type="button"
        onClick={() => handleSelect('light')}
        aria-pressed={!isDark}
        aria-label="Switch to light theme"
        title="Light Theme"
        className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
          !isDark
            ? 'bg-white text-blue-700 shadow-xs border border-slate-200/80'
            : 'text-slate-400 hover:text-slate-200 border border-transparent'
        }`}
      >
        <Sun className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span className={compact ? 'hidden sm:inline' : 'inline'}>Light</span>
      </button>
      <button
        type="button"
        onClick={() => handleSelect('dark')}
        aria-pressed={isDark}
        aria-label="Switch to dark theme"
        title="Dark Theme"
        className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
          isDark
            ? 'bg-blue-600 text-white shadow-xs border border-blue-500/40'
            : 'text-slate-600 hover:text-slate-900 border border-transparent'
        }`}
      >
        <Moon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span className={compact ? 'hidden sm:inline' : 'inline'}>Dark</span>
      </button>
    </div>
  );
}
