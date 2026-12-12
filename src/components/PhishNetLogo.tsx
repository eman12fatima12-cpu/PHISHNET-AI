interface PhishNetLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showSubtitle?: boolean;
}

export function PhishNetLogo({ size = 'md', showSubtitle = false }: PhishNetLogoProps) {
  const dimensions =
    size === 'sm' ? 'h-8 w-8' : size === 'lg' ? 'h-11 w-11' : 'h-9 w-9';
  const titleClass =
    size === 'sm' ? 'text-base' : size === 'lg' ? 'text-xl' : 'text-lg';

  return (
    <div className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0 select-none">
      <div
        className={`${dimensions} relative flex items-center justify-center rounded-xl bg-gradient-to-br from-[#0D1B38] to-[#060D1D] border border-cyan-500/40 shadow-sm overflow-hidden shrink-0`}
        aria-hidden="true"
      >
        <svg viewBox="0 0 64 64" className="h-full w-full p-1" fill="none">
          <defs>
            <linearGradient id="pnLogoShield" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#38BDF8" />
              <stop offset="55%" stopColor="#2563EB" />
              <stop offset="100%" stopColor="#0EA5E9" />
            </linearGradient>
          </defs>
          <path
            d="M32 5L53 13V30C53 43.2 44 53.5 32 58.5C20 53.5 11 43.2 11 30V13L32 5Z"
            fill="#0A1428"
            stroke="url(#pnLogoShield)"
            strokeWidth="3.2"
          />
          <rect
            x="19"
            y="25"
            width="26"
            height="17"
            rx="2.6"
            fill="#0F2347"
            stroke="#38BDF8"
            strokeWidth="2.2"
          />
          <path
            d="M20 26.5L32 35L44 26.5"
            stroke="#7DD3FC"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <path
            d="M38 14V25.5C38 28.4 35.8 30.5 33 30.5C30.8 30.5 29.2 29.1 29.2 27.1"
            stroke="#F43F5E"
            strokeWidth="2.6"
            strokeLinecap="round"
          />
          <circle cx="38" cy="13.5" r="2.2" fill="#F43F5E" />
        </svg>
      </div>
      <div className="flex flex-col leading-none">
        <span className={`font-display ${titleClass} font-bold tracking-tight text-slate-900 dark:text-white`}>
          PHISHNET <span className="text-cyan-600 dark:text-cyan-400">AI</span>
        </span>
        {showSubtitle && (
          <span className="mt-0.5 text-[10px] font-medium tracking-wide text-slate-500 dark:text-slate-400">
            Explainable Threat Defense
          </span>
        )}
      </div>
    </div>
  );
}
