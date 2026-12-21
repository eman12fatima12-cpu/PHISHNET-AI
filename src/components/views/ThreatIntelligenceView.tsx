import { useEffect, useState } from 'react';
import { BrainCircuit, Network, Search } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { DsaSnapshot, HistoryRecord, ModelEvaluationMetrics } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';

interface ThreatIntelligenceViewProps {
  token: string;
}

interface BinarySearchResponse {
  sortedCount: number;
  comparisons: number;
  steps: Array<{
    step: number;
    low: number;
    high: number;
    mid: number;
    midRiskScore: number;
    targetSummary: string;
    decision: string;
  }>;
  matches: HistoryRecord[];
}

export function ThreatIntelligenceView({ token }: ThreatIntelligenceViewProps) {
  const [subTab, setSubTab] = useState<'ml' | 'dsa'>('ml');
  const [models, setModels] = useState<ModelEvaluationMetrics[]>([]);
  const [dsa, setDsa] = useState<DsaSnapshot | null>(null);
  const [loading, setLoading] = useState(true);

  const [selectedModelId, setSelectedModelId] = useState('email-lr');
  const [minRisk, setMinRisk] = useState(60);
  const [bsResult, setBsResult] = useState<BinarySearchResponse | null>(null);
  const [bfsResult, setBfsResult] = useState<{ startNode: string; cluster: string[] } | null>(null);

  useEffect(() => {
    setLoading(true);
    Promise.all([
      apiRequest<{ models: ModelEvaluationMetrics[] }>('/api/intelligence/models', { token }),
      apiRequest<DsaSnapshot>('/api/intelligence/dsa', { token }),
    ])
      .then(([mRes, dRes]) => {
        setModels(mRes.models);
        setDsa(dRes);
        if (mRes.models.length > 0) setSelectedModelId(mRes.models[0].id);
      })
      .finally(() => setLoading(false));
  }, [token]);

  async function runBinarySearch() {
    const res = await apiRequest<BinarySearchResponse>('/api/intelligence/binary-search', {
      method: 'POST',
      token,
      body: { minRisk },
    });
    setBsResult(res);
  }

  async function runBfsCluster(nodeId: string) {
    const res = await apiRequest<{ startNode: string; cluster: string[] }>(
      `/api/intelligence/graph-bfs/${encodeURIComponent(nodeId)}`,
      { token }
    );
    setBfsResult(res);
  }

  if (loading) {
    return <div className="glass-surface h-80 rounded-xl animate-pulse" />;
  }

  const activeModel = models.find((m) => m.id === selectedModelId) || models[0];

  return (
    <div className="space-y-6">
      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30">
            <BrainCircuit className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
          </div>
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              AI Threat Intelligence &amp; DSA Engine
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Live stratified ML evaluation benchmarks, Explainable AI weights, Threat Graph, and DSA telemetry.
            </p>
          </div>
        </div>

        <div className="inline-flex rounded-lg bg-slate-200/80 dark:bg-[#0D1424] p-1 border border-slate-300 dark:border-slate-800">
          <button
            type="button"
            onClick={() => setSubTab('ml')}
            className={`rounded-md px-4 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              subTab === 'ml'
                ? 'bg-blue-600 text-white'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            ML Model Evaluation
          </button>
          <button
            type="button"
            onClick={() => setSubTab('dsa')}
            className={`rounded-md px-4 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
              subTab === 'dsa'
                ? 'bg-blue-600 text-white'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            Data Structures &amp; Algorithms
          </button>
        </div>
      </div>

      {subTab === 'ml' && activeModel && (
        <div className="space-y-6">
          {/* Model Selector Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {models.map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => setSelectedModelId(m.id)}
                className={`text-left rounded-xl p-4 border transition-colors cursor-pointer ${
                  m.id === activeModel.id
                    ? 'glass-elevated border-blue-500/60'
                    : 'glass-surface hover:border-slate-300 dark:hover:border-slate-700'
                }`}
              >
                <div className="text-xs text-slate-500 dark:text-slate-400">{m.module}</div>
                <div className="mt-1 font-display text-sm font-semibold text-slate-900 dark:text-white">{m.name}</div>
                <div className="mt-2 flex items-baseline justify-between font-mono tabular-nums">
                  <span className="text-xs text-slate-500 dark:text-slate-400">F1-Score</span>
                  <span className="text-lg font-semibold text-cyan-600 dark:text-cyan-400">{m.f1Score}%</span>
                </div>
              </button>
            ))}
          </div>

          {/* Comparative Chart + Selected Confusion Matrix */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-4">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  Model Benchmark Comparison
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Held-out 20% stratified test partitions (zero data leakage)
                </p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={models} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.2)" />
                    <XAxis dataKey="name" tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                    <YAxis domain={[0, 100]} tick={{ fill: '#64748B', fontSize: 11 }} stroke="#64748B" />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0D1424',
                        borderColor: '#1E293B',
                        borderRadius: '8px',
                        fontSize: '12px',
                        color: '#F1F5F9',
                      }}
                    />
                    <Bar dataKey="accuracy" name="Accuracy %" fill="#3B82F6" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="precision" name="Precision %" fill="#06B6D4" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="recall" name="Recall %" fill="#8B5CF6" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="f1Score" name="F1-Score %" fill="#10B981" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-4">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">{activeModel.name}</h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {activeModel.algorithm} · Train: {activeModel.trainSamples} / Test: {activeModel.testSamples}
                </p>
              </div>

              <div className="grid grid-cols-4 gap-2 text-center">
                <div className="rounded-lg bg-slate-100 dark:bg-[#070B14] border border-slate-200 dark:border-slate-800 p-2.5">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">Acc</div>
                  <div className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-white">{activeModel.accuracy}%</div>
                </div>
                <div className="rounded-lg bg-slate-100 dark:bg-[#070B14] border border-slate-200 dark:border-slate-800 p-2.5">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">Prec</div>
                  <div className="font-mono text-sm font-semibold tabular-nums text-cyan-600 dark:text-cyan-400">{activeModel.precision}%</div>
                </div>
                <div className="rounded-lg bg-slate-100 dark:bg-[#070B14] border border-slate-200 dark:border-slate-800 p-2.5">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">Rec</div>
                  <div className="font-mono text-sm font-semibold tabular-nums text-violet-600 dark:text-violet-400">{activeModel.recall}%</div>
                </div>
                <div className="rounded-lg bg-slate-100 dark:bg-[#070B14] border border-slate-200 dark:border-slate-800 p-2.5">
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">F1</div>
                  <div className="font-mono text-sm font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">{activeModel.f1Score}%</div>
                </div>
              </div>

              {/* 2x2 Confusion Matrix */}
              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-700 dark:text-slate-300">Test Set Confusion Matrix</div>
                <div className="grid grid-cols-2 gap-2 text-xs font-mono tabular-nums">
                  <div className="rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 p-3">
                    <div className="text-slate-600 dark:text-slate-400 font-sans">True Negative (Safe)</div>
                    <div className="text-xl font-semibold text-emerald-600 dark:text-emerald-400 mt-1">{activeModel.confusionMatrix.tn}</div>
                  </div>
                  <div className="rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 p-3">
                    <div className="text-slate-600 dark:text-slate-400 font-sans">False Positive</div>
                    <div className="text-xl font-semibold text-amber-600 dark:text-amber-400 mt-1">{activeModel.confusionMatrix.fp}</div>
                  </div>
                  <div className="rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3">
                    <div className="text-slate-600 dark:text-slate-400 font-sans">False Negative</div>
                    <div className="text-xl font-semibold text-rose-600 dark:text-rose-400 mt-1">{activeModel.confusionMatrix.fn}</div>
                  </div>
                  <div className="rounded-lg bg-blue-50 dark:bg-blue-500/10 border border-blue-200 dark:border-blue-500/30 p-3">
                    <div className="text-slate-600 dark:text-slate-400 font-sans">True Positive (Threat)</div>
                    <div className="text-xl font-semibold text-blue-600 dark:text-blue-400 mt-1">{activeModel.confusionMatrix.tp}</div>
                  </div>
                </div>
              </div>

              <div className="text-[11px] text-slate-500 dark:text-slate-400">Dataset: {activeModel.datasetSource}</div>
            </div>
          </div>

          {/* Global Feature Importance */}
          <div className="glass-surface rounded-xl p-6 space-y-3">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Top Global Learned Features ({activeModel.name})
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {activeModel.topGlobalFeatures.map((feat) => (
                <div
                  key={feat.feature}
                  className="flex items-center justify-between rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 px-3.5 py-2.5 text-xs"
                >
                  <span className="font-mono text-slate-800 dark:text-slate-200 truncate">{feat.feature}</span>
                  <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400 ml-2 shrink-0">{feat.weight}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {subTab === 'dsa' && dsa && (
        <div className="space-y-6">
          {/* Binary Search Interactive Explorer */}
          <div className="glass-surface rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  Logarithmic Binary Search Over Risk-Sorted History
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Locates all workspace scans with risk score &ge; threshold in O(log N) comparisons.
                </p>
              </div>
              <div className="flex items-center gap-3">
                <label htmlFor="bs-risk" className="text-xs text-slate-700 dark:text-slate-300">
                  Min Risk: <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400">{minRisk}</span>
                </label>
                <input
                  id="bs-risk"
                  type="range"
                  min={0}
                  max={95}
                  step={5}
                  value={minRisk}
                  onChange={(e) => setMinRisk(Number(e.target.value))}
                  className="accent-blue-600"
                />
                <button
                  type="button"
                  onClick={runBinarySearch}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 cursor-pointer"
                >
                  <Search className="h-3.5 w-3.5" aria-hidden="true" />
                  Run Binary Search
                </button>
              </div>
            </div>

            {bsResult && (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 pt-2">
                <div className="lg:col-span-5 space-y-2">
                  <div className="text-xs text-slate-600 dark:text-slate-300">
                    Searched <span className="font-mono text-slate-900 dark:text-white">{bsResult.sortedCount}</span> sorted records in{' '}
                    <span className="font-mono text-cyan-600 dark:text-cyan-400">{bsResult.comparisons}</span> step(s).
                  </div>
                  <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 text-xs">
                    {bsResult.steps.map((s) => (
                      <div key={s.step} className="px-3 py-2 flex items-center justify-between font-mono tabular-nums">
                        <span className="text-slate-500 dark:text-slate-400">
                          Step {s.step}: [{s.low}..{s.high}] mid={s.mid}
                        </span>
                        <span className="text-cyan-600 dark:text-cyan-400">
                          score={s.midRiskScore} ({s.decision})
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
                <div className="lg:col-span-7 space-y-2">
                  <div className="text-xs text-slate-600 dark:text-slate-300">
                    Matched High-Risk Records ({bsResult.matches.length})
                  </div>
                  <div className="max-h-48 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 text-xs">
                    {bsResult.matches.length === 0 ? (
                      <div className="p-3 text-slate-500">No scans met the selected risk threshold.</div>
                    ) : (
                      bsResult.matches.map((m) => (
                        <div key={m.id} className="px-3 py-2 flex items-center justify-between gap-3">
                          <span className="truncate text-slate-800 dark:text-slate-200">{m.targetSummary}</span>
                          <span className="font-mono tabular-nums text-rose-600 dark:text-rose-400 shrink-0">{m.riskScore}/100</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Threat Indicator Relationship Graph + BFS */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 glass-surface rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Network className="h-4 w-4 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                  <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                    Threat Indicator Co-Occurrence Graph
                  </h3>
                </div>
                <span className="text-xs text-slate-500 dark:text-slate-400">Click any node to run BFS cluster traversal</span>
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 p-3">
                <svg viewBox="0 0 640 300" className="w-full h-64" role="img" aria-label="Threat indicator relationship graph">
                  {(() => {
                    const nodes = dsa.threatGraph.nodes;
                    const posMap = new Map<string, { x: number; y: number }>();
                    nodes.forEach((n, idx) => {
                      const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2;
                      const rx = 220;
                      const ry = 105;
                      posMap.set(n.id, {
                        x: 320 + Math.cos(angle) * rx,
                        y: 150 + Math.sin(angle) * ry,
                      });
                    });

                    return (
                      <>
                        {dsa.threatGraph.edges.map((edge, idx) => {
                          const p1 = posMap.get(edge.source);
                          const p2 = posMap.get(edge.target);
                          if (!p1 || !p2) return null;
                          return (
                            <line
                              key={idx}
                              x1={p1.x}
                              y1={p1.y}
                              x2={p2.x}
                              y2={p2.y}
                              stroke="rgba(59, 130, 246, 0.45)"
                              strokeWidth={Math.min(3, 1 + edge.weight * 0.5)}
                            />
                          );
                        })}
                        {nodes.map((node) => {
                          const pos = posMap.get(node.id)!;
                          const inCluster = bfsResult?.cluster.includes(node.id);
                          return (
                            <g
                              key={node.id}
                              onClick={() => runBfsCluster(node.id)}
                              className="cursor-pointer"
                            >
                              <circle
                                cx={pos.x}
                                cy={pos.y}
                                r={inCluster ? 11 : 8}
                                fill={inCluster ? '#06B6D4' : '#3B82F6'}
                                className="stroke-white dark:stroke-slate-900"
                                strokeWidth={2}
                              />
                              <text
                                x={pos.x}
                                y={pos.y + 20}
                                textAnchor="middle"
                                className="fill-slate-700 dark:fill-slate-200"
                                fontSize="9"
                              >
                                {node.label.slice(0, 18)}
                              </text>
                            </g>
                          );
                        })}
                      </>
                    );
                  })()}
                </svg>
              </div>

              {bfsResult && (
                <div className="rounded-lg border border-cyan-500/30 bg-cyan-50 dark:bg-cyan-500/10 px-3.5 py-2.5 text-xs text-cyan-800 dark:text-cyan-200">
                  BFS Cluster from <span className="font-mono font-semibold">{bfsResult.startNode}</span>:{' '}
                  {bfsResult.cluster.join(' → ')}
                </div>
              )}
            </div>

            <div className="lg:col-span-5 glass-surface rounded-xl p-6 space-y-4">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Hash Map &amp; LIFO Stack State
              </h3>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Indicator Hash Map Size: <span className="font-mono text-slate-900 dark:text-white">{dsa.hashMapStats.size}</span> · Load
                Factor: <span className="font-mono text-cyan-600 dark:text-cyan-400">{dsa.hashMapStats.loadFactor}</span>
              </div>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">LIFO Analysis History Stack (Top 5)</div>
                <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 text-xs">
                  {dsa.historyStackTop.slice(0, 5).map((item, idx) => (
                    <div key={item.id} className="px-3 py-2 flex items-center justify-between gap-2">
                      <span className="font-mono text-slate-400 dark:text-slate-500">#{idx}</span>
                      <span className="flex-1 truncate text-slate-800 dark:text-slate-200">{item.targetSummary}</span>
                      <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400">{item.riskScore}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">FIFO Request Queue (Recent Jobs)</div>
                <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 text-xs">
                  {dsa.requestQueueRecent.length === 0 ? (
                    <div className="p-3 text-slate-500">Run a scan to observe real-time FIFO job execution timings.</div>
                  ) : (
                    dsa.requestQueueRecent.slice(0, 4).map((job) => (
                      <div key={job.jobId} className="px-3 py-2 flex items-center justify-between font-mono tabular-nums">
                        <span className="text-slate-800 dark:text-slate-200">{job.jobId} ({job.moduleType})</span>
                        <span className="text-emerald-600 dark:text-emerald-400">{job.durationMs} ms</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Complexity Table */}
          <div className="glass-surface rounded-xl p-6 space-y-3">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Time &amp; Space Complexity Reference
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-2 pr-4 font-medium">Data Structure / Algorithm</th>
                    <th className="py-2 pr-4 font-medium">Application Role</th>
                    <th className="py-2 pr-4 font-medium">Time Complexity</th>
                    <th className="py-2 font-medium">Space Complexity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {dsa.complexities.map((row) => (
                    <tr key={row.structure}>
                      <td className="py-2.5 pr-4 font-semibold text-slate-900 dark:text-slate-100">{row.structure}</td>
                      <td className="py-2.5 pr-4 text-slate-600 dark:text-slate-300">{row.role}</td>
                      <td className="py-2.5 pr-4 font-mono text-cyan-600 dark:text-cyan-400">{row.timeComplexity}</td>
                      <td className="py-2.5 font-mono text-slate-600 dark:text-slate-300">{row.spaceComplexity}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
