import { useState } from 'react';
import { Link2 } from 'lucide-react';
import type { UrlAnalysisResult, UserProfile } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { ExplainableResultPanel } from '../ExplainableResultPanel';

interface UrlAnalyzerViewProps {
  token: string;
  user: UserProfile | null;
}

export function UrlAnalyzerView({ token, user }: UrlAnalyzerViewProps) {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<UrlAnalysisResult>('/api/analyze/url', {
        method: 'POST',
        token,
        body: { url: urlInput },
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'URL analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-500/30">
              <Link2 className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">Intelligent URL Analyzer</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Analyzes URLs statically as structured data—never opening or redirecting to suspicious destinations.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setUrlInput('https://login.microsoftonline.auth-verify-portal.tk/oauth2/token')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-rose-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Typosquat URL
            </button>
            <button
              type="button"
              onClick={() => setUrlInput('http://185.220.101.4/wp-admin/bank-of-america/login.htm')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-amber-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              IP-Literal URL
            </button>
            <button
              type="button"
              onClick={() => setUrlInput('https://www.nist.gov/cyberframework')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-emerald-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              Safe Reference URL
            </button>
          </div>
        </div>

        <form onSubmit={handleAnalyze} className="space-y-4">
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              required
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/login"
              aria-label="URL to analyze"
              className="flex-1 rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-4 py-2.5 font-mono text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading}
              className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {loading ? 'Inspecting URL...' : 'Analyze URL'}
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
          {/* Structural Breakdown */}
          <div className="glass-surface rounded-xl p-5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-4">Static Structural Decomposition</h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
              <div>
                <div className="text-slate-500 dark:text-slate-400">Protocol</div>
                <div className={`mt-1 font-mono font-semibold uppercase ${result.protocol === 'https' ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}>
                  {result.protocol}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Root Domain</div>
                <div className="mt-1 font-mono text-slate-900 dark:text-slate-100 truncate">{result.domain || '—'}</div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Subdomain Depth</div>
                <div className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {result.subdomainCount} {result.subdomain ? `(${result.subdomain})` : ''}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">IP-Literal Host</div>
                <div className={`mt-1 font-mono font-semibold ${result.hasIpAddress ? 'text-rose-600 dark:text-rose-400' : 'text-slate-800 dark:text-slate-200'}`}>
                  {result.hasIpAddress ? 'Yes (High Risk)' : 'No'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">URL Length</div>
                <div className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100">{result.urlLength} chars</div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Special Characters</div>
                <div className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100">{result.suspiciousCharsCount}</div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Hostname Entropy</div>
                <div className="mt-1 font-mono tabular-nums text-slate-900 dark:text-slate-100">{result.entropy} bits</div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400">Flagged Keywords</div>
                <div className="mt-1 font-mono text-amber-700 dark:text-amber-300 truncate">
                  {result.keywordsDetected.length > 0 ? result.keywordsDetected.join(', ') : 'None'}
                </div>
              </div>
            </div>
          </div>

          <ExplainableResultPanel
            moduleLabel="Intelligent URL Analyzer"
            target={result.url}
            explanation={result.explanation}
            timestamp={result.createdAt}
            analyst={user}
            extraNotes={[
              { label: 'Domain / Protocol', value: `${result.domain} (${result.protocol.toUpperCase()})` },
              { label: 'Lexical Entropy', value: `${result.entropy} bits` },
            ]}
          />
        </div>
      )}
    </div>
  );
}
