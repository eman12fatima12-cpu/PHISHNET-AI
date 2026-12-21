import { useEffect, useState } from 'react';
import { Eye, History, Search, Trash2, X } from 'lucide-react';
import type { ExplainableReport, HistoryRecord, UserProfile } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { ExplainableResultPanel, getClassificationVisuals } from '../ExplainableResultPanel';

interface HistoryViewProps {
  token: string;
  user: UserProfile | null;
}

export function HistoryView({ token, user }: HistoryViewProps) {
  const [records, setRecords] = useState<HistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [moduleFilter, setModuleFilter] = useState('all');
  const [classFilter, setClassFilter] = useState('all');
  const [queryText, setQueryText] = useState('');

  const [detailLoading, setDetailLoading] = useState(false);
  const [selectedDetail, setSelectedDetail] = useState<{
    record: HistoryRecord;
    explanation: ExplainableReport | null;
  } | null>(null);

  async function loadHistory() {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (moduleFilter !== 'all') params.set('module', moduleFilter);
      if (classFilter !== 'all') params.set('classification', classFilter);
      if (queryText.trim()) params.set('q', queryText.trim());
      const res = await apiRequest<{ records: HistoryRecord[] }>(`/api/history?${params.toString()}`, { token });
      setRecords(res.records);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load analysis history.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadHistory();
  }, [token, moduleFilter, classFilter]);

  async function inspectRecord(id: number) {
    setDetailLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{
        record: HistoryRecord;
        explanation: ExplainableReport | null;
      }>(`/api/history/${id}/detail`, { token });
      setSelectedDetail(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load analysis details.');
    } finally {
      setDetailLoading(false);
    }
  }

  async function deleteRecord(id: number) {
    setError(null);
    try {
      await apiRequest(`/api/history/${id}`, { method: 'DELETE', token });
      if (selectedDetail?.record.id === id) setSelectedDetail(null);
      loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete record.');
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-200 flex items-center justify-between gap-3"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-rose-700 dark:text-rose-200 hover:opacity-80 cursor-pointer shrink-0"
            aria-label="Dismiss error"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      )}
      <div className="glass-surface rounded-xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30">
              <History className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">Analysis History</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Search, filter, inspect Explainable AI breakdowns, or export PDF reports for any historical scan.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter by module"
              value={moduleFilter}
              onChange={(e) => setModuleFilter(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3 py-2 text-xs text-slate-800 dark:text-slate-200 focus:border-blue-500 focus:outline-none"
            >
              <option value="all">All Modules</option>
              <option value="email">Email</option>
              <option value="url">URL</option>
              <option value="website">Website</option>
              <option value="message">Message</option>
            </select>

            <select
              aria-label="Filter by classification"
              value={classFilter}
              onChange={(e) => setClassFilter(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3 py-2 text-xs text-slate-800 dark:text-slate-200 focus:border-blue-500 focus:outline-none"
            >
              <option value="all">All Classifications</option>
              <option value="Likely Phishing">Likely Phishing</option>
              <option value="Suspicious">Suspicious</option>
              <option value="Likely Safe">Likely Safe</option>
            </select>
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            loadHistory();
          }}
          className="flex gap-2"
        >
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-slate-400 dark:text-slate-500 absolute left-3 top-2.5" aria-hidden="true" />
            <input
              type="text"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              placeholder="Search subject, domain, URL, or message snippet..."
              className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] pl-9 pr-3.5 py-2 text-xs text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
          >
            Search
          </button>
        </form>

        {loading ? (
          <div className="h-48 rounded-lg bg-slate-200/70 dark:bg-slate-900/50 animate-pulse" />
        ) : records.length === 0 ? (
          <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60 p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No matching analysis records found. Run a scan in Email, URL, Website, or Message modules to log new history.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Module</th>
                  <th className="py-2.5 pr-4 font-medium">Target Summary</th>
                  <th className="py-2.5 pr-4 font-medium">Classification</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Risk</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Confidence</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Date</th>
                  <th className="py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {records.map((rec) => {
                  const vis = getClassificationVisuals(rec.classification);
                  const Icon = vis.Icon;
                  return (
                    <tr key={rec.id} className="hover:bg-slate-100/70 dark:hover:bg-slate-900/40 transition-colors">
                      <td className="py-3 pr-4 capitalize text-slate-600 dark:text-slate-300">{rec.moduleType}</td>
                      <td className="py-3 pr-4 max-w-xs truncate font-medium text-slate-900 dark:text-slate-200">{rec.targetSummary}</td>
                      <td className="py-3 pr-4">
                        <span className={`inline-flex items-center gap-1.5 font-medium ${vis.textClass}`}>
                          <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                          {rec.classification}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-900 dark:text-white">{rec.riskScore}</td>
                      <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">{rec.confidence}%</td>
                      <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {rec.createdAt.slice(0, 16).replace('T', ' ')}
                      </td>
                      <td className="py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => inspectRecord(rec.id)}
                            aria-label={`Inspect scan ${rec.id}`}
                            className="rounded p-1.5 text-slate-500 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-800 hover:text-blue-600 dark:hover:text-cyan-400 cursor-pointer"
                          >
                            <Eye className="h-4 w-4" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => deleteRecord(rec.id)}
                            aria-label={`Delete scan ${rec.id}`}
                            className="rounded p-1.5 text-slate-500 dark:text-slate-400 hover:bg-slate-200 dark:hover:bg-slate-800 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                          >
                            <Trash2 className="h-4 w-4" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {detailLoading && <div className="glass-surface h-48 rounded-xl animate-pulse" />}

      {selectedDetail && selectedDetail.explanation && (
        <div className="space-y-2">
          <div className="flex items-center justify-between px-1">
            <span className="text-xs font-semibold text-blue-600 dark:text-cyan-400">
              Detailed Record Inspection · {selectedDetail.record.targetSummary}
            </span>
            <button
              type="button"
              onClick={() => setSelectedDetail(null)}
              className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" /> Close Detail
            </button>
          </div>
          <ExplainableResultPanel
            moduleLabel={`${selectedDetail.record.moduleType.toUpperCase()} Historical Audit`}
            target={selectedDetail.record.targetSummary}
            explanation={selectedDetail.explanation}
            timestamp={selectedDetail.record.createdAt}
            analyst={user}
          />
        </div>
      )}
    </div>
  );
}
