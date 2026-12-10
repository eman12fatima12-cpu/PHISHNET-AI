import { AlertTriangle, CheckCircle2, Download, Info, ShieldAlert } from 'lucide-react';
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ExplainableReport, ThreatClassification, UserProfile } from '../types/phishnet';
import { downloadIndividualScanPdf } from '../utils/pdfReport';

interface ExplainableResultPanelProps {
  moduleLabel: string;
  target: string;
  explanation: ExplainableReport;
  timestamp: string;
  analyst?: UserProfile | null;
  extraNotes?: Array<{ label: string; value: string }>;
}

export function getClassificationVisuals(classification: ThreatClassification) {
  if (classification === 'Likely Phishing') {
    return {
      textClass: 'text-rose-600 dark:text-rose-400',
      surfaceClass: 'bg-rose-50 dark:bg-rose-500/10 border-rose-200 dark:border-rose-500/30',
      barColor: '#F43F5E',
      Icon: ShieldAlert,
    };
  }
  if (classification === 'Suspicious') {
    return {
      textClass: 'text-amber-600 dark:text-amber-400',
      surfaceClass: 'bg-amber-50 dark:bg-amber-500/10 border-amber-200 dark:border-amber-500/30',
      barColor: '#F59E0B',
      Icon: AlertTriangle,
    };
  }
  return {
    textClass: 'text-emerald-600 dark:text-emerald-400',
    surfaceClass: 'bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30',
    barColor: '#10B981',
    Icon: CheckCircle2,
  };
}

export function ExplainableResultPanel({
  moduleLabel,
  target,
  explanation,
  timestamp,
  analyst,
  extraNotes,
}: ExplainableResultPanelProps) {
  const { textClass, surfaceClass, barColor, Icon } = getClassificationVisuals(explanation.classification);

  const chartData = explanation.topFeatures.map((f) => ({
    name: f.label.length > 26 ? `${f.label.slice(0, 24)}...` : f.label,
    fullName: f.label,
    contribution: f.contribution,
    value: f.value,
  }));

  return (
    <div className="glass-surface rounded-xl p-6 space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 dark:border-slate-800/80 pb-5">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span>{moduleLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{new Date(timestamp).toLocaleString()}</span>
          </div>
          <div className="flex items-center gap-3">
            <div className={`flex h-9 w-9 items-center justify-center rounded-lg border ${surfaceClass}`}>
              <Icon className={`h-5 w-5 ${textClass}`} aria-hidden="true" />
            </div>
            <div>
              <h3 className={`text-xl font-semibold tracking-tight ${textClass}`}>
                {explanation.classification}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">{explanation.modelEnsemble}</p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4">
          <div className="text-right">
            <div className="text-xs text-slate-500 dark:text-slate-400">Risk Score</div>
            <div className="font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {explanation.riskScore}
              <span className="text-sm font-normal text-slate-500"> / 100</span>
            </div>
          </div>
          <div className="h-9 w-px bg-slate-200 dark:bg-slate-800" />
          <div className="text-right">
            <div className="text-xs text-slate-500 dark:text-slate-400">Model Confidence</div>
            <div className="font-mono text-2xl font-semibold tabular-nums text-cyan-600 dark:text-cyan-400">
              {explanation.confidence}%
            </div>
          </div>
          <button
            type="button"
            onClick={() =>
              downloadIndividualScanPdf({
                moduleLabel,
                target,
                explanation,
                timestamp,
                analyst,
                extraNotes,
              })
            }
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900/90 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/60 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Download PDF
          </button>
        </div>
      </div>

      {/* Risk Progress Bar */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
          <span>Calibrated Threat Probability</span>
          <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">{explanation.riskScore}%</span>
        </div>
        <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-900">
          <div
            className="h-full rounded-full transition-all duration-500"
            style={{ width: `${Math.min(100, Math.max(3, explanation.riskScore))}%`, backgroundColor: barColor }}
          />
        </div>
      </div>

      {/* Narrative Summary */}
      <div className="space-y-2">
        <h4 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Explainable AI Reasoning</h4>
        <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">{explanation.summary}</p>
      </div>

      {/* Feature Attribution Chart & Table */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 pt-2">
        <div className="lg:col-span-7 space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Feature Contribution Breakdown</h4>
            <span className="text-xs text-slate-500 dark:text-slate-400">+ Risk / - Safe</span>
          </div>
          <div className="h-56 w-full rounded-lg bg-slate-50 dark:bg-[#070B14]/70 border border-slate-200 dark:border-slate-800/70 p-3">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} layout="vertical" margin={{ top: 4, right: 20, left: 8, bottom: 4 }}>
                <XAxis
                  type="number"
                  stroke="#64748B"
                  tick={{ fill: '#64748B', fontSize: 11 }}
                  axisLine={{ stroke: '#CBD5E1' }}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={150}
                  stroke="#64748B"
                  tick={{ fill: '#475569', fontSize: 11 }}
                  axisLine={{ stroke: '#CBD5E1' }}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(59, 130, 246, 0.08)' }}
                  contentStyle={{
                    backgroundColor: '#0D1424',
                    borderColor: '#1E293B',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Bar dataKey="contribution" radius={[0, 4, 4, 0]}>
                  {chartData.map((entry, idx) => (
                    <Cell
                      key={`${entry.fullName}-${idx}`}
                      fill={entry.contribution >= 0 ? '#F43F5E' : '#10B981'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-5 space-y-3">
          <h4 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Top Signal Evidence</h4>
          <div className="divide-y divide-slate-200 dark:divide-slate-800/80 border border-slate-200 dark:border-slate-800/80 rounded-lg bg-slate-50 dark:bg-[#070B14]/50">
            {explanation.topFeatures.map((feat, i) => (
              <div key={`${feat.feature}-${i}`} className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
                <div className="min-w-0">
                  <div className="font-medium text-slate-800 dark:text-slate-200 truncate">{feat.label}</div>
                  <div className="text-slate-500 dark:text-slate-400 truncate">{feat.value}</div>
                </div>
                <span
                  className={`font-mono tabular-nums font-medium shrink-0 ${
                    feat.contribution >= 0 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {feat.contribution >= 0 ? `+${feat.contribution}` : feat.contribution}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recommendations */}
      <div className="space-y-2.5 border-t border-slate-200 dark:border-slate-800/80 pt-5">
        <h4 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Recommended Protective Actions</h4>
        <ul className="space-y-2">
          {explanation.recommendations.map((rec, idx) => (
            <li key={idx} className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300">
              <span className="font-mono text-xs text-cyan-600 dark:text-cyan-400 mt-0.5 tabular-nums">0{idx + 1}.</span>
              <span>{rec}</span>
            </li>
          ))}
        </ul>
      </div>

      {/* Probabilistic Disclaimer */}
      <div className="flex items-start gap-2.5 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800/80 px-3.5 py-3 text-xs text-slate-600 dark:text-slate-400">
        <Info className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" aria-hidden="true" />
        <span>{explanation.disclaimer}</span>
      </div>
    </div>
  );
}
