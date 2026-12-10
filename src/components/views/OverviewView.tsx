import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DashboardOverview } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { getClassificationVisuals } from '../ExplainableResultPanel';

interface OverviewViewProps {
  token: string;
  onNavigate: (tab: string) => void;
}

export function OverviewView({ token, onNavigate }: OverviewViewProps) {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    apiRequest<DashboardOverview>('/api/dashboard/overview', { token })
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load dashboard overview.'))
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="glass-surface h-28 rounded-xl animate-pulse" />
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 glass-surface h-72 rounded-xl animate-pulse" />
          <div className="lg:col-span-5 glass-surface h-72 rounded-xl animate-pulse" />
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="glass-surface rounded-xl p-6 text-sm text-rose-600 dark:text-rose-300 border-rose-500/30">
        {error || 'Failed to load workspace telemetry.'}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 4 KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="glass-surface rounded-xl p-5 space-y-2">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Total Scans Conducted</div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {data.totals.totalScans}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Mean risk score {data.totals.avgRiskScore} / 100
          </div>
        </div>

        <div className="glass-surface rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Phishing Attempts Detected</span>
            <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400" aria-hidden="true" />
          </div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-rose-600 dark:text-rose-400">
            {data.totals.phishingDetected}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">High-confidence threat flags</div>
        </div>

        <div className="glass-surface rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Suspicious Artifacts</span>
            <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          </div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
            {data.totals.suspiciousDetected}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Recommended for manual review</div>
        </div>

        <div className="glass-surface rounded-xl p-5 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Safe Content Analyzed</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          </div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
            {data.totals.safeAnalyzed}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">Verified benign patterns</div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">Threat Detection Trend</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">Daily classification volume across all scanners</p>
            </div>
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('analytics')}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-cyan-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Full Analytics <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('reports')}
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Reports <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.timeline} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                <XAxis dataKey="date" tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <YAxis allowDecimals={false} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0D1424',
                    borderColor: '#1E293B',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Area type="monotone" dataKey="phishing" name="Likely Phishing" stackId="1" stroke="#F43F5E" fill="#F43F5E" fillOpacity={0.28} />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stackId="1" stroke="#F59E0B" fill="#F59E0B" fillOpacity={0.24} />
                <Area type="monotone" dataKey="safe" name="Likely Safe" stackId="1" stroke="#10B981" fill="#10B981" fillOpacity={0.22} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">Detections by Vector</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Distribution across Email, URL, Website, and Message</p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.byModule} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                <XAxis dataKey="module" tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <YAxis allowDecimals={false} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0D1424',
                    borderColor: '#1E293B',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Bar dataKey="phishing" name="Likely Phishing" stackId="a" fill="#F43F5E" />
                <Bar dataKey="suspicious" name="Suspicious" stackId="a" fill="#F59E0B" />
                <Bar dataKey="safe" name="Likely Safe" stackId="a" fill="#10B981" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Priority Alerts & AI Insights */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">Priority Alert Queue</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">Highest-risk findings ranked via Binary Max-Heap</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('intelligence')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
            >
              Inspect Heap &amp; Graph
            </button>
          </div>

          {data.priorityAlerts.length === 0 ? (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60 p-5 text-xs text-slate-500 dark:text-slate-400">
              No elevated alerts in queue. Run a scan in any module to populate priority triage.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60">
              {data.priorityAlerts.map((alert) => {
                const vis = getClassificationVisuals(alert.classification);
                return (
                  <div key={alert.id} className="flex items-center justify-between gap-4 px-4 py-3 text-xs">
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-medium text-slate-800 dark:text-slate-200 truncate">{alert.targetSummary}</div>
                      <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400">
                        <span className="capitalize">{alert.moduleType}</span>
                        <span aria-hidden="true">·</span>
                        <span className={vis.textClass}>{alert.classification}</span>
                      </div>
                    </div>
                    <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-white shrink-0">
                      {alert.riskScore}
                      <span className="text-xs font-normal text-slate-500">/100</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-violet-600 dark:text-violet-400" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">AI Security Insights</h2>
          </div>
          <ul className="space-y-3">
            {data.insights.map((insight, idx) => (
              <li
                key={idx}
                className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60 px-4 py-3 text-xs leading-relaxed text-slate-700 dark:text-slate-300"
              >
                {insight}
              </li>
            ))}
          </ul>
          <div className="pt-1 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => onNavigate('email')}
              className="rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500 transition-colors cursor-pointer"
            >
              Scan Email
            </button>
            <button
              type="button"
              onClick={() => onNavigate('url')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 transition-colors cursor-pointer"
            >
              Analyze URL
            </button>
          </div>
        </div>
      </div>

      {/* Recent Detection History */}
      <div className="glass-surface rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">Recent Detection History</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Latest persisted records from SQLite</p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="text-xs font-medium text-blue-600 dark:text-cyan-400 hover:underline cursor-pointer"
          >
            View All Records
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Module</th>
                <th className="py-2.5 pr-4 font-medium">Target</th>
                <th className="py-2.5 pr-4 font-medium">Classification</th>
                <th className="py-2.5 pr-4 font-medium text-right">Risk Score</th>
                <th className="py-2.5 pr-4 font-medium text-right">Confidence</th>
                <th className="py-2.5 font-medium text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
              {data.recentHistory.map((item) => {
                const vis = getClassificationVisuals(item.classification);
                const Icon = vis.Icon;
                return (
                  <tr key={item.id} className="hover:bg-slate-100/70 dark:hover:bg-slate-900/40 transition-colors">
                    <td className="py-3 pr-4 capitalize text-slate-600 dark:text-slate-300">{item.moduleType}</td>
                    <td className="py-3 pr-4 max-w-xs truncate text-slate-900 dark:text-slate-200 font-medium">{item.targetSummary}</td>
                    <td className="py-3 pr-4">
                      <span className={`inline-flex items-center gap-1.5 font-medium ${vis.textClass}`}>
                        <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                        {item.classification}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-900 dark:text-white">{item.riskScore}</td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">{item.confidence}%</td>
                    <td className="py-3 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {item.createdAt.slice(0, 16).replace('T', ' ')}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
