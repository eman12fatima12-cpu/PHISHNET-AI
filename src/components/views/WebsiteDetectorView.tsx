import { useState } from 'react';
import { Globe, Lock, ShieldAlert } from 'lucide-react';
import type { UserProfile, WebsiteAssessmentResult } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { ExplainableResultPanel } from '../ExplainableResultPanel';

interface WebsiteDetectorViewProps {
  token: string;
  user: UserProfile | null;
}

export function WebsiteDetectorView({ token, user }: WebsiteDetectorViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<WebsiteAssessmentResult | null>(null);

  async function handleAssess(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<WebsiteAssessmentResult>('/api/analyze/website', {
        method: 'POST',
        token,
        body: { url: urlInput },
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Website assessment failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-violet-500/15 border border-violet-500/30">
              <Globe className="h-5 w-5 text-violet-600 dark:text-violet-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Fake Website Legitimacy Detector
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Performs controlled read-only TLS certificate &amp; domain pattern checks without executing scripts or downloading page files.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setUrlInput('https://www.wikipedia.org')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-emerald-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Verify Wikipedia.org
            </button>
            <button
              type="button"
              onClick={() => setUrlInput('http://paypa1-security-update.xyz/signin')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-rose-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Simulate Lookalike Domain
            </button>
          </div>
        </div>

        <form onSubmit={handleAssess} className="space-y-4">
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              required
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://portal.example.org"
              aria-label="Website URL to assess"
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-4 py-2.5 font-mono text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading}
              className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {loading ? 'Checking Metadata...' : 'Assess Website Legitimacy'}
            </button>
          </div>
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}
        </form>
      </div>

      {result && (
        <div className="space-y-5">
          {/* TLS & Risk Indicators Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 glass-surface rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <Lock className="h-4 w-4 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                Read-Only TLS Certificate Inspection
              </div>
              <div className="space-y-2 text-xs">
                <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
                  <span className="text-slate-500 dark:text-slate-400">HTTPS Enabled</span>
                  <span className={`font-mono font-semibold ${result.httpsEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}>
                    {result.httpsEnabled ? 'Yes' : 'No (Plaintext HTTP)'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
                  <span className="text-slate-500 dark:text-slate-400">Certificate Chain</span>
                  <span className="font-mono text-slate-800 dark:text-slate-200">
                    {result.tlsSummary.valid === true
                      ? 'Verified Trusted CA'
                      : result.tlsSummary.valid === false
                        ? 'Unverified / Missing'
                        : 'Unavailable'}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
                  <span className="text-slate-500 dark:text-slate-400">Issuer</span>
                  <span className="font-mono text-slate-800 dark:text-slate-200">{result.tlsSummary.issuer || '—'}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
                  <span className="text-slate-500 dark:text-slate-400">Days Remaining</span>
                  <span className="font-mono tabular-nums text-slate-800 dark:text-slate-200">
                    {result.tlsSummary.daysRemaining !== null ? `${result.tlsSummary.daysRemaining} days` : '—'}
                  </span>
                </div>
                <p className="pt-1 text-slate-500 dark:text-slate-400 leading-relaxed">{result.tlsSummary.note}</p>
              </div>
            </div>

            <div className="lg:col-span-7 glass-surface rounded-xl p-5 space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <ShieldAlert className="h-4 w-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                Website Risk Indicators ({result.riskIndicators.length})
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60">
                {result.riskIndicators.map((ind, idx) => (
                  <div key={idx} className="px-4 py-3 space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">{ind.indicator}</span>
                      <span
                        className={`font-mono uppercase text-[11px] ${
                          ind.severity === 'high'
                            ? 'text-rose-600 dark:text-rose-400'
                            : ind.severity === 'medium'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {ind.severity}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{ind.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <ExplainableResultPanel
            moduleLabel="Fake Website Detector"
            target={result.url}
            explanation={result.explanation}
            timestamp={result.createdAt}
            analyst={user}
            extraNotes={[
              { label: 'TLS Issuer', value: result.tlsSummary.issuer || 'N/A' },
              { label: 'Domain Patterns', value: result.domainPatterns.join(', ') || 'Standard' },
            ]}
          />
        </div>
      )}
    </div>
  );
}
