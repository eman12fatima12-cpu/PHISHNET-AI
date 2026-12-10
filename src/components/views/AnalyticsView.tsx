import { useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  Building2,
  Download,
  PieChart as PieChartIcon,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Legend,
  Line,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ScannerModuleType, ThreatAnalyticsResponse } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';

interface AnalyticsViewProps {
  token: string;
  onNavigate?: (tab: string) => void;
}

interface TooltipPayloadEntry {
  name?: string;
  value?: number | string;
  color?: string;
  unit?: string;
}

function AnalyticsTooltip({
  active,
  payload,
  label,
  suffix = '',
}: {
  active?: boolean;
  payload?: TooltipPayloadEntry[];
  label?: string;
  suffix?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;

  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1424] px-3.5 py-2.5 text-xs shadow-lg">
      {label && <div className="mb-1.5 font-mono font-semibold text-slate-900 dark:text-white">{label}</div>}
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <span
                className="inline-block h-2 w-2 rounded-sm shrink-0"
                style={{ backgroundColor: entry.color || '#3B82F6' }}
              />
              {entry.name}
            </span>
            <span className="font-mono tabular-nums font-semibold text-slate-900 dark:text-white">
              {entry.value}
              {suffix}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function AnalyticsView({ token, onNavigate }: AnalyticsViewProps) {
  const [windowDays, setWindowDays] = useState<'7' | '14' | '30' | 'all'>('30');
  const [moduleFilter, setModuleFilter] = useState<'all' | ScannerModuleType>('all');
  const [trendMode, setTrendMode] = useState<'volume' | 'rate'>('volume');
  const [data, setData] = useState<ThreatAnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    apiRequest<ThreatAnalyticsResponse>(
      `/api/dashboard/analytics?days=${encodeURIComponent(windowDays)}&module=${encodeURIComponent(moduleFilter)}`,
      { token }
    )
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load threat analytics.'))
      .finally(() => setLoading(false));
  }, [token, windowDays, moduleFilter]);

  function exportAnalyticsCsv() {
    if (!data) return;
    const lines: string[] = [];
    lines.push('SECTION,LABEL,TOTAL,PHISHING,SUSPICIOUS,SAFE,RATE_OR_RISK');
    for (const t of data.trends) {
      lines.push(`TREND,${t.date},${t.total},${t.phishing},${t.suspicious},${t.safe},${t.avgRiskScore}`);
    }
    for (const d of data.departmentStats) {
      lines.push(
        `DEPARTMENT,"${d.department.replace(/"/g, '""')}",${d.total},${d.phishing},${d.suspicious},${d.safe},${d.attackRate}%`
      );
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phishnet-threat-analytics-${windowDays}d.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="glass-surface h-20 rounded-xl animate-pulse" />
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="glass-surface h-28 rounded-xl animate-pulse" />
          ))}
        </div>
        <div className="glass-surface h-80 rounded-xl animate-pulse" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="glass-surface rounded-xl p-6 text-sm text-rose-600 dark:text-rose-300 border-rose-500/30">
        {error || 'Failed to load analytics data.'}
      </div>
    );
  }

  const nonZeroClassificationPie = data.classificationRates.filter((c) => c.count > 0);
  const topDepartments = data.departmentStats.slice(0, 7);

  return (
    <div className="space-y-6">
      {/* Control Header & Time/Vector Filters */}
      <div className="glass-surface rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30 shrink-0">
            <BarChart3 className="h-5 w-5 text-blue-600 dark:text-cyan-400" aria-hidden="true" />
          </div>
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Historical Threat Analytics Dashboard
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Interactive visualizations of phishing trends, classification rates, and department attack exposure.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
            {(
              [
                { id: '7', label: '7D' },
                { id: '14', label: '14D' },
                { id: '30', label: '30D' },
                { id: 'all', label: 'All' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setWindowDays(opt.id)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  windowDays === opt.id
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
            {(
              [
                { id: 'all', label: 'All Vectors' },
                { id: 'email', label: 'Email' },
                { id: 'url', label: 'URL' },
                { id: 'website', label: 'Website' },
                { id: 'message', label: 'Message' },
              ] as const
            ).map((mod) => (
              <button
                key={mod.id}
                type="button"
                onClick={() => setModuleFilter(mod.id)}
                className={`rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  moduleFilter === mod.id
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {mod.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={exportAnalyticsCsv}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export CSV
          </button>
        </div>
      </div>

      {/* 4 KPI Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="glass-surface rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Scans in Window</span>
            <Activity className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
          </div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {data.summary.totalScans}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Mean risk {data.summary.avgRiskScore} / 100
          </div>
        </div>

        <div className="glass-surface rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Phishing Detection Rate</span>
            <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400" aria-hidden="true" />
          </div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-rose-600 dark:text-rose-400">
            {data.summary.phishingRate}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {data.summary.phishingCount} high-risk phishing hits
          </div>
        </div>

        <div className="glass-surface rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Suspicious Review Rate</span>
            <TrendingUp className="h-4 w-4 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          </div>
          <div className="font-mono text-3xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
            {data.summary.suspiciousRate}%
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {data.summary.suspiciousCount} flagged · {data.summary.safeRate}% safe
          </div>
        </div>

        <div className="glass-surface rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Top Attacked Department</span>
            <Building2 className="h-4 w-4 text-violet-600 dark:text-violet-400" aria-hidden="true" />
          </div>
          <div className="font-display text-xl font-semibold text-slate-900 dark:text-white truncate pt-1">
            {data.summary.topAttackedDepartment}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Highest combined threat pressure
          </div>
        </div>
      </div>

      {/* Chart 1: Historical Phishing Threat Trends */}
      <div className="glass-surface rounded-xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Historical Phishing Threat Trends
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Daily classification volume and severity score progression across recorded dates
            </p>
          </div>

          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setTrendMode('volume')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                trendMode === 'volume'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Volume &amp; Mean Risk
            </button>
            <button
              type="button"
              onClick={() => setTrendMode('rate')}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                trendMode === 'rate'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Threat Rate % Trend
            </button>
          </div>
        </div>

        <div className="h-72 w-full">
          {data.trends.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
              <span>No threat telemetry matches the selected filters.</span>
              {onNavigate && (
                <button
                  type="button"
                  onClick={() => onNavigate('email')}
                  className="rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                >
                  Run a New Scan
                </button>
              )}
            </div>
          ) : trendMode === 'volume' ? (
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={data.trends} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                <XAxis dataKey="date" tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <YAxis yAxisId="left" allowDecimals={false} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  domain={[0, 100]}
                  tick={{ fill: '#0EA5E9', fontSize: 11 }}
                  stroke="#0EA5E9"
                />
                <Tooltip content={<AnalyticsTooltip />} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="phishing"
                  name="Likely Phishing"
                  stackId="1"
                  stroke="#F43F5E"
                  fill="#F43F5E"
                  fillOpacity={0.28}
                />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="suspicious"
                  name="Suspicious"
                  stackId="1"
                  stroke="#F59E0B"
                  fill="#F59E0B"
                  fillOpacity={0.22}
                />
                <Area
                  yAxisId="left"
                  type="monotone"
                  dataKey="safe"
                  name="Likely Safe"
                  stackId="1"
                  stroke="#10B981"
                  fill="#10B981"
                  fillOpacity={0.2}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="avgRiskScore"
                  name="Mean Risk Score"
                  stroke="#0EA5E9"
                  strokeWidth={2}
                  strokeDasharray="4 4"
                  dot={{ r: 3, fill: '#0EA5E9' }}
                />
              </ComposedChart>
            </ResponsiveContainer>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.trends} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                <XAxis dataKey="date" tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <YAxis domain={[0, 100]} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" unit="%" />
                <Tooltip content={<AnalyticsTooltip suffix="%" />} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Area
                  type="monotone"
                  dataKey="phishingRate"
                  name="Elevated Threat Rate %"
                  stroke="#F43F5E"
                  fill="#F43F5E"
                  fillOpacity={0.25}
                />
                <Area
                  type="monotone"
                  dataKey="avgRiskScore"
                  name="Mean Risk Score"
                  stroke="#38BDF8"
                  fill="#38BDF8"
                  fillOpacity={0.14}
                />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Chart 2: Classification Rates Breakdown (Donut + Normalized Vector Comparison) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <PieChartIcon className="h-4 w-4 text-blue-600 dark:text-cyan-400" aria-hidden="true" />
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Classification Rate Share
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Overall proportion of phishing, suspicious, and benign scans
              </p>
            </div>
          </div>

          <div className="h-56 w-full">
            {nonZeroClassificationPie.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-500 dark:text-slate-400">
                No records in selected filter window.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={nonZeroClassificationPie}
                    dataKey="count"
                    nameKey="classification"
                    innerRadius={52}
                    outerRadius={84}
                    paddingAngle={3}
                  >
                    {nonZeroClassificationPie.map((entry) => (
                      <Cell key={entry.classification} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<AnalyticsTooltip />} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800/80 border-t border-slate-200 dark:border-slate-800/80 text-xs">
            {data.classificationRates.map((item) => (
              <div key={item.classification} className="flex items-center justify-between py-2.5">
                <span className="flex items-center gap-2 font-medium text-slate-700 dark:text-slate-200">
                  <span
                    className="inline-block h-2.5 w-2.5 rounded-sm shrink-0"
                    style={{ backgroundColor: item.color }}
                  />
                  {item.classification}
                </span>
                <span className="font-mono tabular-nums text-slate-900 dark:text-white">
                  {item.count} scans <span className="text-slate-500 dark:text-slate-400">({item.rate}%)</span>
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-4">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Classification Rates by Attack Vector
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Percentage breakdown of verdict rates within Email, URL, Website, and Message channels
            </p>
          </div>

          <div className="h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.vectorRates} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                <XAxis dataKey="module" tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                <YAxis domain={[0, 100]} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" unit="%" />
                <Tooltip content={<AnalyticsTooltip suffix="%" />} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Bar dataKey="phishingRate" name="Likely Phishing %" stackId="rates" fill="#F43F5E" />
                <Bar dataKey="suspiciousRate" name="Suspicious %" stackId="rates" fill="#F59E0B" />
                <Bar dataKey="safeRate" name="Likely Safe %" stackId="rates" fill="#10B981" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Chart 3: Top Attacked Departments */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Top Attacked Departments
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Organizational targets ranked by phishing and suspicious attempts
              </p>
            </div>
          </div>

          <div className="h-80 w-full">
            {topDepartments.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-500 dark:text-slate-400">
                No department-attributed scans in selected window.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topDepartments}
                  layout="vertical"
                  margin={{ top: 8, right: 20, left: 20, bottom: 8 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                  <YAxis
                    type="category"
                    dataKey="department"
                    width={150}
                    tick={{ fill: '#64748B', fontSize: 11 }}
                    stroke="#64748B"
                  />
                  <Tooltip content={<AnalyticsTooltip />} />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                  <Bar dataKey="phishing" name="Likely Phishing" stackId="dept" fill="#F43F5E" />
                  <Bar dataKey="suspicious" name="Suspicious" stackId="dept" fill="#F59E0B" />
                  <Bar dataKey="safe" name="Likely Safe" stackId="dept" fill="#10B981" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-4">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Department Exposure Matrix
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Exact targeted scan volume, threat hit rate, and mean risk per unit
            </p>
          </div>

          {topDepartments.length === 0 ? (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-5 text-xs text-slate-500 dark:text-slate-400">
              No department records available for this window.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-3 font-medium">Department</th>
                    <th className="py-2 pr-3 font-medium text-right">Hits</th>
                    <th className="py-2 pr-3 font-medium text-right">Threat %</th>
                    <th className="py-2 font-medium text-right">Avg Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {topDepartments.map((dept) => (
                    <tr key={dept.department} className="hover:bg-slate-100/70 dark:hover:bg-slate-900/40">
                      <td className="py-2.5 pr-3 font-medium text-slate-900 dark:text-slate-100">
                        {dept.department}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-rose-600 dark:text-rose-400 font-semibold">
                        {dept.phishing + dept.suspicious}
                        <span className="text-slate-400 font-normal">/{dept.total}</span>
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {dept.attackRate}%
                      </td>
                      <td className="py-2.5 text-right font-mono tabular-nums text-cyan-700 dark:text-cyan-400 font-semibold">
                        {dept.avgRiskScore}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
