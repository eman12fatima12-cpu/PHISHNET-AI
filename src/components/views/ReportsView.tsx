import { useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import type { HistoryRecord, SecurityReportRecord, UserProfile } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { downloadAggregateSecurityPdf } from '../../utils/pdfReport';

interface ReportsViewProps {
  token: string;
  user: UserProfile | null;
}

export function ReportsView({ token, user }: ReportsViewProps) {
  const [reports, setReports] = useState<SecurityReportRecord[]>([]);
  const [history, setHistory] = useState<HistoryRecord[]>([]);
  const [title, setTitle] = useState('Monthly Phishing Defense Audit');
  const [dateFrom, setDateFrom] = useState('2025-01-01');
  const [dateTo, setDateTo] = useState('2027-12-31');
  const [creating, setCreating] = useState(false);

  async function loadData() {
    const [rRes, hRes] = await Promise.all([
      apiRequest<{ reports: SecurityReportRecord[] }>('/api/reports', { token }),
      apiRequest<{ records: HistoryRecord[] }>('/api/history', { token }),
    ]);
    setReports(rRes.reports);
    setHistory(hRes.records);
  }

  useEffect(() => {
    loadData();
  }, [token]);

  const filteredRecords = history.filter((rec) => {
    const d = rec.createdAt.slice(0, 10);
    return (!dateFrom || d >= dateFrom) && (!dateTo || d <= dateTo);
  });

  const phishingCount = filteredRecords.filter((r) => r.classification === 'Likely Phishing').length;
  const suspiciousCount = filteredRecords.filter((r) => r.classification === 'Suspicious').length;
  const safeCount = filteredRecords.filter((r) => r.classification === 'Likely Safe').length;

  const pieData = [
    { name: 'Likely Phishing', value: phishingCount, color: '#F43F5E' },
    { name: 'Suspicious', value: suspiciousCount, color: '#F59E0B' },
    { name: 'Likely Safe', value: safeCount, color: '#10B981' },
  ].filter((d) => d.value > 0);

  async function handleGenerateReport(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    try {
      const res = await apiRequest<{ report: SecurityReportRecord; records: HistoryRecord[] }>(
        '/api/reports/generate',
        {
          method: 'POST',
          token,
          body: { title, reportType: 'Executive Threat Audit', dateFrom, dateTo },
        }
      );
      await loadData();
      downloadAggregateSecurityPdf({ report: res.report, records: res.records, analyst: user });
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30">
              <FileText className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Security Reports &amp; PDF Export
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Filter detections by date range, archive audit snapshots in SQLite, and download formatted PDFs.
              </p>
            </div>
          </div>

          <form onSubmit={handleGenerateReport} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="report-title" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Report Title
              </label>
              <input
                id="report-title"
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2 text-sm text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="report-from" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Start Date
                </label>
                <input
                  id="report-from"
                  type="date"
                  value={dateFrom}
                  onChange={(e) => setDateFrom(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2 font-mono text-xs text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="report-to" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  End Date
                </label>
                <input
                  id="report-to"
                  type="date"
                  value={dateTo}
                  onChange={(e) => setDateTo(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2 font-mono text-xs text-slate-900 dark:text-white focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-200 dark:border-slate-800/80 pt-4">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Matching records in range:{' '}
                <span className="font-mono font-semibold text-slate-900 dark:text-white">{filteredRecords.length}</span>
              </div>
              <button
                type="submit"
                disabled={creating}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                {creating ? 'Generating PDF...' : 'Save Snapshot & Download PDF'}
              </button>
            </div>
          </form>
        </div>

        {/* Live Distribution Pie */}
        <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-3">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Risk Distribution in Window
          </h3>
          <div className="h-52 w-full">
            {pieData.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">
                No scans within selected date range.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={48} outerRadius={78} paddingAngle={3}>
                    {pieData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0D1424',
                      borderColor: '#1E293B',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: '#F1F5F9',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
          <div className="grid grid-cols-3 gap-2 text-center text-xs font-mono tabular-nums">
            <div className="text-rose-600 dark:text-rose-400">Phishing: {phishingCount}</div>
            <div className="text-amber-600 dark:text-amber-400">Suspicious: {suspiciousCount}</div>
            <div className="text-emerald-600 dark:text-emerald-400">Safe: {safeCount}</div>
          </div>
        </div>
      </div>

      {/* Saved Reports Archive */}
      <div className="glass-surface rounded-xl p-6 space-y-4">
        <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
          Archived Security Reports
        </h3>
        {reports.length === 0 ? (
          <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60 p-6 text-xs text-slate-500 dark:text-slate-400">
            No report snapshots archived yet. Use the form above to generate and download your first PDF audit report.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Title</th>
                  <th className="py-2 pr-4 font-medium">Window</th>
                  <th className="py-2 pr-4 font-medium text-right">Total</th>
                  <th className="py-2 pr-4 font-medium text-right">Phishing</th>
                  <th className="py-2 pr-4 font-medium text-right">Mean Risk</th>
                  <th className="py-2 font-medium text-right">Export</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {reports.map((rep) => (
                  <tr key={rep.id}>
                    <td className="py-3 pr-4 font-medium text-slate-900 dark:text-slate-200">{rep.title}</td>
                    <td className="py-3 pr-4 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {rep.dateFrom} → {rep.dateTo}
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-900 dark:text-white">{rep.totalScanned}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-rose-600 dark:text-rose-400">{rep.phishingCount}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-cyan-600 dark:text-cyan-400">{rep.averageRiskScore}</td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => downloadAggregateSecurityPdf({ report: rep, records: filteredRecords, analyst: user })}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        PDF
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
