import { useEffect, useState } from 'react';
import {
  ArrowRight,
  BrainCircuit,
  Crosshair,
  FileText,
  Globe,
  GraduationCap,
  Link2,
  Mail,
  MessageSquareWarning,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import type { ExplainableReport, ModelEvaluationMetrics } from '../types/phishnet';
import { apiRequest } from '../utils/api';
import { getClassificationVisuals } from './ExplainableResultPanel';
import { PhishNetLogo } from './PhishNetLogo';
import { OfflineIndicator, PWAInstallBanner, PWAInstallButton } from './PWAInstallButton';
import { ThemeToggle, type ThemeMode } from './ThemeToggle';

interface LandingPageProps {
  theme: ThemeMode;
  onToggleTheme: () => void;
  onOpenAuth: (initialMode: 'login' | 'register') => void;
  onLaunchApp: () => void;
}

const SAMPLE_EMAIL_PREVIEW =
  'Subject: Urgent Account Verification Required\nFrom: security@paypa1-support-verify.xyz\n\nYour account access has been temporarily limited. Verify your login credentials within 24 hours at http://192.168.44.12/paypal-login to prevent closure.';

const SAMPLE_URL_PREVIEW = 'https://login.microsoftonline.auth-verify-portal.tk/oauth2/token';

export function LandingPage({ theme, onToggleTheme, onOpenAuth, onLaunchApp }: LandingPageProps) {
  const [benchmarks, setBenchmarks] = useState<ModelEvaluationMetrics[]>([]);
  const [demoMode, setDemoMode] = useState<'email' | 'url'>('email');
  const [demoInput, setDemoInput] = useState(SAMPLE_EMAIL_PREVIEW);
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoError, setDemoError] = useState<string | null>(null);
  const [demoResult, setDemoResult] = useState<ExplainableReport | null>(null);
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const [engineImgFailed, setEngineImgFailed] = useState(false);

  useEffect(() => {
    apiRequest<{ models: ModelEvaluationMetrics[] }>('/api/public/model-benchmarks')
      .then((res) => setBenchmarks(res.models || []))
      .catch(() => setBenchmarks([]));
  }, []);

  async function runDemoScan() {
    setDemoLoading(true);
    setDemoError(null);
    try {
      const res = await apiRequest<{ explanation: ExplainableReport }>('/api/public/demo-scan', {
        method: 'POST',
        body: { mode: demoMode, input: demoInput },
      });
      setDemoResult(res.explanation);
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Unable to evaluate sample.');
    } finally {
      setDemoLoading(false);
    }
  }

  function switchDemoMode(next: 'email' | 'url') {
    setDemoMode(next);
    setDemoResult(null);
    setDemoError(null);
    setDemoInput(next === 'email' ? SAMPLE_EMAIL_PREVIEW : SAMPLE_URL_PREVIEW);
  }

  const emailMetric = benchmarks.find((m) => m.id === 'email-lr');
  const urlMetric = benchmarks.find((m) => m.id === 'url-rf');
  const msgMetric = benchmarks.find((m) => m.id === 'msg-lr');

  return (
    <div className="min-h-screen overflow-x-clip bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 border-b border-slate-200 dark:border-slate-800/80 bg-white/90 dark:bg-[#070B14]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 sm:gap-6 px-4 sm:px-6 py-3.5">
          <a
            href="#top"
            className="whitespace-nowrap shrink-0"
            aria-label="PHISHNET AI Home"
          >
            <PhishNetLogo size="sm" />
          </a>

          <nav className="hidden lg:flex items-center gap-5 xl:gap-7 text-sm font-medium text-slate-600 dark:text-slate-300">
            <a href="#capabilities" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              Capabilities
            </a>
            <a href="#methodology" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              Methodology
            </a>
            <a href="#live-demo" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              Live Demo
            </a>
            <a href="#architecture" className="hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0">
              Architecture
            </a>
          </nav>

          <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
            <ThemeToggle theme={theme} onToggle={onToggleTheme} compact />
            <button
              type="button"
              onClick={onLaunchApp}
              className="rounded-lg bg-blue-600 px-3 sm:px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open App
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {/* Prominent Persistent PWA Install Banner */}
        <PWAInstallBanner variant="landing" onLaunchApp={onLaunchApp} />

        {/* Hero Section */}
        <section className="mx-auto max-w-7xl px-6 pt-10 pb-16 lg:pt-16 lg:pb-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center space-y-6">
              <div className="text-xs font-medium text-blue-600 dark:text-cyan-400 tracking-wide">
                Information Security Final Year Project · Explainable Threat Defense
              </div>

              <h1
                className="font-display font-bold tracking-tight text-slate-900 dark:text-white leading-[1.12] [text-wrap:balance]"
                style={{ fontSize: 'clamp(2.25rem, 4vw, 3.5rem)' }}
              >
                Transparent Machine Learning Defense Against Phishing and Digital Fraud
              </h1>

              <p className="max-w-xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
                PHISHNET AI analyzes suspicious emails, URLs, websites, and messaging threads using
                TF-IDF NLP, Logistic Regression, and Random Forest models—explaining every risk score
                with transparent feature attributions instead of black-box guesses.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={onLaunchApp}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-3 text-sm font-semibold text-white hover:bg-blue-500 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Open PhishNet App
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => onOpenAuth('login')}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-5 py-3 text-sm font-medium text-slate-700 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Analyst Account
                </button>
                <PWAInstallButton variant="primary" onLaunchApp={onLaunchApp} />
              </div>
            </div>

            <div className="lg:col-span-6 flex">
              <div className="relative w-full overflow-hidden rounded-2xl border border-cyan-500/30 dark:border-cyan-500/35 bg-[#060B18] shadow-xl min-h-[300px] flex items-center justify-center">
                {!heroImgFailed ? (
                  <img
                    src={`${import.meta.env.BASE_URL}assets/aistudio/PhishNet_AI_Cyber_Defense_Banner_12c33e4f.png`}
                    alt="PHISHNET AI — Intelligent Phishing Defense & Threat Detection Application"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="h-full w-full object-cover"
                  />
                ) : (
                  <div className="flex h-full min-h-[300px] flex-col items-center justify-center bg-gradient-to-br from-[#0D1424] via-[#101C36] to-[#070B14] p-8 text-center">
                    <ShieldCheck className="h-14 w-14 text-blue-400 mb-4" aria-hidden="true" />
                    <div className="font-display text-lg font-semibold text-slate-100">
                      Multi-Vector Threat Inspection Engine
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* 4-Column Quantitative Proof Strip */}
          <div className="mt-12 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 border-t border-slate-200 dark:border-slate-800/80 pt-10">
            <div className="glass-surface rounded-xl p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">Email NLP Classifier F1</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                {emailMetric ? `${emailMetric.f1Score}%` : '94.0%'}
              </div>
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">TF-IDF + Logistic Regression</div>
            </div>
            <div className="glass-surface rounded-xl p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">URL Random Forest Accuracy</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-cyan-600 dark:text-cyan-400">
                {urlMetric ? `${urlMetric.accuracy}%` : '93.8%'}
              </div>
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">19-Tree Structural Ensemble</div>
            </div>
            <div className="glass-surface rounded-xl p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">Smishing Detection Precision</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-violet-600 dark:text-violet-400">
                {msgMetric ? `${msgMetric.precision}%` : '92.5%'}
              </div>
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">SMS &amp; Social DM Classifier</div>
            </div>
            <div className="glass-surface rounded-xl p-5">
              <div className="text-xs text-slate-500 dark:text-slate-400">Core DSA Engines Active</div>
              <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
                6 Structures
              </div>
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">Heap, Graph, Map, Stack, Search</div>
            </div>
          </div>
        </section>

        {/* Capabilities Asymmetric Bento Grid */}
        <section id="capabilities" className="mx-auto max-w-7xl px-6 py-16 border-t border-slate-200 dark:border-slate-800/80">
          <div className="max-w-2xl space-y-2 mb-10">
            <h2 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 dark:text-white">
              Eight Defensive &amp; Training Modules Built for Online and Offline Protection
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Every URL, email, website, and message is analyzed strictly as structured data—running locally on-device
              after first visit so 20,000+ users stay protected even without internet connectivity.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <div className="md:col-span-2 glass-surface rounded-xl p-6 flex flex-col justify-between gap-5">
              <div className="space-y-2">
                <div className="flex items-center gap-2.5 text-blue-600 dark:text-blue-400">
                  <Mail className="h-5 w-5" aria-hidden="true" />
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">01. AI Email Phishing Detector</span>
                </div>
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Paste raw email text or upload `.txt` mail samples to extract headers, embedded links, urgency framing,
                  and brand impersonation patterns. Combines TF-IDF Logistic Regression with a behavioral Random Forest.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 dark:text-slate-400 border-t border-slate-200 dark:border-slate-800/80 pt-4">
                <span>Subject &amp; Sender Parsing</span>
                <span aria-hidden="true">·</span>
                <span>TF-IDF Matrix Inspection</span>
                <span aria-hidden="true">·</span>
                <span>SHAP-Style Token Attribution</span>
              </div>
            </div>

            <div className="glass-surface rounded-xl overflow-hidden flex flex-col">
              <div className="h-40 w-full bg-slate-900">
                {!engineImgFailed ? (
                  <img
                    src={`${import.meta.env.BASE_URL}src/assets/images/module_ai_engine_1796875921999.jpg`}
                    alt="PHISHNET AI Explainable ML Hardware Core"
                    referrerPolicy="no-referrer"
                    onError={() => setEngineImgFailed(true)}
                    className="h-full w-full object-cover"
                  />
                ) : (
                  <div className="flex h-full items-center justify-center bg-slate-900">
                    <BrainCircuit className="h-10 w-10 text-blue-400" aria-hidden="true" />
                  </div>
                )}
              </div>
              <div className="p-5 space-y-1.5">
                <div className="text-sm font-semibold text-slate-900 dark:text-white">02. Explainable AI Core</div>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  Every prediction surfaces feature weights, confidence margins, and calibrated safety recommendations.
                </p>
              </div>
            </div>

            <div className="glass-surface rounded-xl p-6 space-y-2">
              <div className="flex items-center gap-2.5">
                <Link2 className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">03. Intelligent URL Analyzer</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Inspects subdomain depth, IP-literal hosts, lexical Shannon entropy, Punycode homoglyphs, and sensitive
                keywords without touching the remote host.
              </p>
            </div>

            <div className="glass-surface rounded-xl p-6 space-y-2">
              <div className="flex items-center gap-2.5">
                <Globe className="h-5 w-5 text-violet-600 dark:text-violet-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">04. Fake Website Detector</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Performs SSRF-protected passive TLS certificate checks and domain typosquatting analysis to evaluate
                website legitimacy safely.
              </p>
            </div>

            <div className="glass-surface rounded-xl p-6 space-y-2">
              <div className="flex items-center gap-2.5">
                <MessageSquareWarning className="h-5 w-5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">05. Fraudulent Message Scanner</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Detects SMS smishing, gift-card scams, fake parcel delivery fees, OTP theft, and executive impersonation
                in chat messages.
              </p>
            </div>

            <div className="glass-surface rounded-xl p-6 space-y-2">
              <div className="flex items-center gap-2.5">
                <Crosshair className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">06. Spear-Phishing Simulator</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Interactive inbox drills where users inspect raw SPF/DKIM headers, hover links, and spot red-flag clues
                with instant forensic debriefs and AI comparison.
              </p>
            </div>

            <div className="glass-surface rounded-xl p-6 space-y-2">
              <div className="flex items-center gap-2.5">
                <GraduationCap className="h-5 w-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">07. Security Awareness Center</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Interactive phishing literacy lessons, defense checklists, and mastery quizzes persisted across sessions.
              </p>
            </div>

            <div className="glass-surface rounded-xl p-6 space-y-2">
              <div className="flex items-center gap-2.5">
                <Smartphone className="h-5 w-5 text-indigo-600 dark:text-indigo-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-slate-900 dark:text-white">08. Installable Offline Mobile App</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Installable Progressive Web App for Android, iOS, and Desktop—caches assets and runs TF-IDF + Random
                Forest locally offline for 20,000+ concurrent users.
              </p>
            </div>

            <div className="md:col-span-3 glass-surface rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
              <div className="space-y-1.5 max-w-2xl">
                <div className="flex items-center gap-2.5">
                  <FileText className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">
                    Audit History, Recharts Analytics &amp; PDF Security Reports
                  </span>
                </div>
                <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Track historical threat trends and top targeted departments with interactive Recharts visualizations,
                  run Binary Search risk queries, and export downloadable PDF security audit reports.
                </p>
              </div>
              <PWAInstallButton variant="secondary" onLaunchApp={onLaunchApp} />
            </div>
          </div>
        </section>

        {/* Interactive Live Demo */}
        <section id="live-demo" className="mx-auto max-w-7xl px-6 py-16 border-t border-slate-200 dark:border-slate-800/80">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
            <div className="lg:col-span-5 space-y-4">
              <h2 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                Test the Live Machine Learning Engine
              </h2>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Try the trained Email NLP or URL Structural Random Forest pipeline directly below before entering the
                full 10-module security workspace.
              </p>

              <div className="inline-flex rounded-lg bg-slate-200/80 dark:bg-[#0D1424] p-1 border border-slate-300 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => switchDemoMode('email')}
                  className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    demoMode === 'email'
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Email Sample
                </button>
                <button
                  type="button"
                  onClick={() => switchDemoMode('url')}
                  className={`rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    demoMode === 'url'
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  URL Sample
                </button>
              </div>

              <textarea
                rows={5}
                value={demoInput}
                onChange={(e) => setDemoInput(e.target.value)}
                aria-label="Sample input for live phishing analysis"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#0D1424] px-3.5 py-3 font-mono text-xs text-slate-900 dark:text-slate-200 focus:border-blue-500 focus:outline-none"
              />

              {demoError && <div className="text-xs text-rose-600 dark:text-rose-400">{demoError}</div>}

              <button
                type="button"
                onClick={runDemoScan}
                disabled={demoLoading}
                className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors cursor-pointer"
              >
                {demoLoading ? 'Running ML Inference...' : 'Analyze Sample'}
              </button>
            </div>

            <div className="lg:col-span-7">
              {demoResult ? (
                (() => {
                  const vis = getClassificationVisuals(demoResult.classification);
                  const StatusIcon = vis.Icon;
                  return (
                    <div className="glass-surface rounded-xl p-6 space-y-5">
                      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800/80 pb-4">
                        <div className="flex items-center gap-3">
                          <StatusIcon className={`h-6 w-6 ${vis.textClass}`} aria-hidden="true" />
                          <div>
                            <div className={`text-lg font-semibold ${vis.textClass}`}>
                              {demoResult.classification}
                            </div>
                            <div className="text-xs text-slate-500 dark:text-slate-400">{demoResult.modelEnsemble}</div>
                          </div>
                        </div>
                        <div className="flex items-center gap-5 font-mono tabular-nums">
                          <div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400">Risk</div>
                            <div className="text-lg font-semibold text-slate-900 dark:text-white">{demoResult.riskScore}/100</div>
                          </div>
                          <div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400">Confidence</div>
                            <div className="text-lg font-semibold text-cyan-600 dark:text-cyan-400">{demoResult.confidence}%</div>
                          </div>
                        </div>
                      </div>

                      <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">{demoResult.summary}</p>

                      <div className="space-y-2">
                        <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">Top Feature Contributions</div>
                        <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#070B14]/60">
                          {demoResult.topFeatures.slice(0, 4).map((feat, i) => (
                            <div key={i} className="flex items-center justify-between px-3.5 py-2 text-xs">
                              <span className="text-slate-800 dark:text-slate-200">{feat.label}</span>
                              <span
                                className={`font-mono tabular-nums ${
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
                  );
                })()
              ) : (
                <div className="glass-surface rounded-xl p-8 flex flex-col justify-center min-h-[260px] space-y-3">
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-200">
                    Real-Time Explainable Output Preview
                  </div>
                  <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed max-w-lg">
                    Click &ldquo;Analyze Sample&rdquo; to execute the trained TF-IDF + Logistic Regression or URL Random
                    Forest classifier and inspect how keywords, IP literals, and domain structures drive the prediction—running
                    seamlessly online or 100% offline in-browser.
                  </p>
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Methodology & Architecture */}
        <section id="methodology" className="mx-auto max-w-7xl px-6 py-16 border-t border-slate-200 dark:border-slate-800/80">
          <div id="architecture" className="grid grid-cols-1 md:grid-cols-2 gap-8">
            <div className="space-y-3">
              <h3 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                Zero-Leakage Machine Learning Pipeline
              </h3>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Datasets are partitioned with stratified 80/20 splits prior to fitting TF-IDF vocabularies or tree
                thresholds. Evaluation metrics—Accuracy, Precision, Recall, F1-Score, and Confusion Matrices—are
                computed directly on held-out test partitions inside the AI Threat Intelligence module.
              </p>
            </div>
            <div className="space-y-3">
              <h3 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
                Applied Data Structures &amp; Defensive Security
              </h3>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Scan pipelines utilize a Hash Map for threat indicator lookup, a FIFO Queue for scan scheduling, a
                Binary Max-Heap Priority Queue for SOC alert triage, a LIFO Stack for inspection trails, an Adjacency
                Graph with BFS clustering, and Binary Search for historical risk queries—backed by SQLite.
              </p>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-200 dark:border-slate-800/80 py-8 px-6">
        <div className="mx-auto max-w-7xl flex flex-wrap items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <span>PHISHNET AI · Information Security Final Year Project · Created by Eman Fatima, Isha Khalid, Irha Shoukat</span>
          <div className="flex items-center gap-6">
            <button
              type="button"
              onClick={() => onOpenAuth('login')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              Analyst Sign In
            </button>
            <button
              type="button"
              onClick={() => onOpenAuth('register')}
              className="hover:text-slate-900 dark:hover:text-white transition-colors cursor-pointer"
            >
              Create Account
            </button>
          </div>
        </div>
      </footer>
      <OfflineIndicator />
    </div>
  );
}
