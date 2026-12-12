import { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileSpreadsheet,
  Layers,
  Link2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  BulkUrlAnalyzeResponse,
  BulkUrlScanRow,
  ThreatClassification,
  UrlAnalysisResult,
  UserProfile,
} from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { ExplainableResultPanel, getClassificationVisuals } from '../ExplainableResultPanel';

interface UrlAnalyzerViewProps {
  token: string;
  user: UserProfile | null;
}

const SAMPLE_MIXED_BULK_URLS = [
  'https://login.microsoftonline.auth-verify-portal.tk/oauth2/token',
  'http://185.220.101.4/wp-admin/bank-of-america/login.htm',
  'https://paypai-resolution-center.click/signin/confirm-identity',
  'https://bit.ly/urgent-payroll-verify-login',
  'https://account-verification-portal-helpdesk.ru/paypal/signin',
  'https://www.nist.gov/cyberframework',
  'https://github.com/torvalds/linux',
  'https://login.microsoftonline.com/',
].join('\n');

function parseUrlLines(raw: string): string[] {
  const seen = new Set<string>();
  const lines = raw
    .split(/[\r\n,;]+/)
    .map((part) => part.replace(/^["'\s]+|["'\s]+$/g, ''))
    .filter(Boolean);

  const unique: string[] = [];
  for (const item of lines) {
    if (!seen.has(item)) {
      seen.add(item);
      unique.push(item);
    }
    if (unique.length >= 50) break;
  }
  return unique;
}

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function UrlAnalyzerView({ token, user }: UrlAnalyzerViewProps) {
  const [scanMode, setScanMode] = useState<'single' | 'bulk'>('single');

  // Single URL state
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);

  // Bulk URL & Domain Scanner state
  const [bulkInput, setBulkInput] = useState(SAMPLE_MIXED_BULK_URLS);
  const [bulkLoading, setBulkLoading] = useState(false);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const [bulkResult, setBulkResult] = useState<BulkUrlAnalyzeResponse | null>(null);
  const [selectedRowIndex, setSelectedRowIndex] = useState<number | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [classificationFilter, setClassificationFilter] = useState<'all' | ThreatClassification | 'invalid'>('all');
  const [sortOrder, setSortOrder] = useState<'order' | 'risk-desc' | 'risk-asc'>('risk-desc');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const parsedBulkList = useMemo(() => parseUrlLines(bulkInput), [bulkInput]);

  const filteredBulkRows = useMemo(() => {
    if (!bulkResult) return [];
    const q = searchQuery.trim().toLowerCase();

    const filtered = bulkResult.results.filter((row) => {
      if (classificationFilter === 'invalid' && row.valid) return false;
      if (
        classificationFilter !== 'all' &&
        classificationFilter !== 'invalid' &&
        (!row.valid || row.classification !== classificationFilter)
      ) {
        return false;
      }
      if (q) {
        const hay = `${row.input} ${row.domain} ${row.signaturesMatched.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (sortOrder === 'risk-desc') {
      return [...filtered].sort((a, b) => b.riskScore - a.riskScore || a.index - b.index);
    }
    if (sortOrder === 'risk-asc') {
      return [...filtered].sort((a, b) => a.riskScore - b.riskScore || a.index - b.index);
    }
    return [...filtered].sort((a, b) => a.index - b.index);
  }, [bulkResult, searchQuery, classificationFilter, sortOrder]);

  const selectedBulkRow: BulkUrlScanRow | null = useMemo(() => {
    if (!bulkResult || selectedRowIndex === null) return null;
    return bulkResult.results.find((r) => r.index === selectedRowIndex) || null;
  }, [bulkResult, selectedRowIndex]);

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

  async function handleBulkAnalyze(e: React.FormEvent) {
    e.preventDefault();
    const urls = parseUrlLines(bulkInput);
    if (urls.length === 0) {
      setBulkError('Enter at least one URL or domain (e.g., paypa1-verify.xyz or https://nist.gov).');
      return;
    }

    setBulkError(null);
    setBulkLoading(true);
    setSelectedRowIndex(null);

    try {
      const res = await apiRequest<BulkUrlAnalyzeResponse>('/api/analyze/url/batch', {
        method: 'POST',
        token,
        body: { urls },
      });
      setBulkResult(res);
      const topRisk = [...res.results].filter((r) => r.valid).sort((a, b) => b.riskScore - a.riskScore)[0];
      if (topRisk) setSelectedRowIndex(topRisk.index);
    } catch (err) {
      setBulkError(err instanceof Error ? err.message : 'Bulk URL scan failed.');
    } finally {
      setBulkLoading(false);
    }
  }

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      const extracted = parseUrlLines(text).filter(
        (tokenStr) => tokenStr.includes('.') || tokenStr.startsWith('http')
      );
      if (extracted.length === 0) {
        setBulkError('No valid URLs or domain names were detected in the uploaded file.');
        return;
      }
      setBulkError(null);
      setBulkInput(extracted.slice(0, 50).join('\n'));
    };
    reader.readAsText(file);
    e.target.value = '';
  }

  function handleExportCsv() {
    if (!bulkResult) return;
    const headers = [
      'Row',
      'Input',
      'Normalized URL',
      'Valid',
      'Protocol',
      'Root Domain',
      'Subdomain Depth',
      'Signatures Matched',
      'Classification',
      'Risk Score',
      'Confidence (%)',
    ];
    const lines = [
      headers.map(escapeCsvCell).join(','),
      ...bulkResult.results.map((r) =>
        [
          r.index + 1,
          r.input,
          r.normalizedUrl,
          r.valid ? 'Yes' : 'No',
          r.protocol.toUpperCase(),
          r.domain,
          r.subdomainCount,
          r.signaturesMatched.join('; '),
          r.valid ? r.classification : 'Invalid Input',
          r.riskScore,
          r.confidence,
        ]
          .map(escapeCsvCell)
          .join(',')
      ),
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phishnet-bulk-url-scan-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      {/* Scanner Mode Switcher & Header */}
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/15 border border-cyan-500/30">
              {scanMode === 'single' ? (
                <Link2 className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
              ) : (
                <Layers className="h-5 w-5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
              )}
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                {scanMode === 'single' ? 'Intelligent URL Analyzer' : 'Bulk URL & Domain Scanner'}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {scanMode === 'single'
                  ? 'Analyzes URLs statically as structured data—never opening or redirecting to suspicious destinations.'
                  : 'Evaluate up to 50 URLs and domains simultaneously for typosquatting, high-risk TLDs, shorteners, and IP-literals.'}
              </p>
            </div>
          </div>

          <div
            role="tablist"
            aria-label="URL scanner mode"
            className="inline-flex rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-[#070B14] p-1 gap-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={scanMode === 'single'}
              onClick={() => setScanMode('single')}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                scanMode === 'single'
                  ? 'bg-white dark:bg-blue-600/20 text-blue-700 dark:text-white shadow-sm border border-slate-200 dark:border-blue-500/30'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              Single URL Scan
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={scanMode === 'bulk'}
              onClick={() => setScanMode('bulk')}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                scanMode === 'bulk'
                  ? 'bg-white dark:bg-blue-600/20 text-blue-700 dark:text-white shadow-sm border border-slate-200 dark:border-blue-500/30'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Bulk URL &amp; Domain Table</span>
            </button>
          </div>
        </div>

        {scanMode === 'single' ? (
          <>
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

            <form onSubmit={handleAnalyze} className="space-y-4">
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  type="text"
                  required
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/login or suspicious-domain.xyz"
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
          </>
        ) : (
          <form onSubmit={handleBulkAnalyze} className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setBulkInput(SAMPLE_MIXED_BULK_URLS)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-blue-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
                >
                  Load Mixed Batch (8 Links)
                </button>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:border-cyan-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer"
                >
                  <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Import .TXT / .CSV</span>
                </button>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".txt,.csv,text/plain,text/csv"
                  onChange={handleFileUpload}
                  className="hidden"
                />
                {bulkInput && (
                  <button
                    type="button"
                    onClick={() => {
                      setBulkInput('');
                      setBulkResult(null);
                      setSelectedRowIndex(null);
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Clear</span>
                  </button>
                )}
              </div>

              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {parsedBulkList.length} / 50 unique targets queued
              </span>
            </div>

            <textarea
              rows={6}
              value={bulkInput}
              onChange={(e) => setBulkInput(e.target.value)}
              placeholder={'Paste multiple URLs or domains (one per line or comma-separated), e.g.\nhttps://paypai-resolution-center.click/signin\nhttp://185.220.101.4/wp-admin/login.htm\nhttps://github.com/torvalds/linux'}
              aria-label="Multiple URLs or domains to scan simultaneously"
              className="w-full rounded-xl border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-4 py-3 font-mono text-xs leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />

            {bulkError && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                {bulkError}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Supports full HTTP/HTTPS links, IP hosts, shortened URLs, or bare domain names without hitting external sites.
              </p>
              <button
                type="submit"
                disabled={bulkLoading || parsedBulkList.length === 0}
                className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-600 px-5 py-2.5 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-500 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {bulkLoading
                    ? `Scanning ${parsedBulkList.length} Targets...`
                    : `Scan ${parsedBulkList.length} Links Simultaneously`}
                </span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Single URL Output */}
      {scanMode === 'single' && result && (
        <div className="space-y-5">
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

      {/* Bulk Scanner Table Output */}
      {scanMode === 'bulk' && bulkResult && (
        <div className="space-y-5">
          {/* Summary Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="glass-surface rounded-xl p-4">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Total Scanned</div>
              <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
                {bulkResult.summary.total}
              </div>
            </div>
            <div className="glass-surface rounded-xl p-4">
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-rose-600 dark:text-rose-400">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                Likely Phishing
              </div>
              <div className="mt-1 font-display text-2xl font-bold tabular-nums text-rose-600 dark:text-rose-400">
                {bulkResult.summary.phishingCount}
              </div>
            </div>
            <div className="glass-surface rounded-xl p-4">
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-amber-600 dark:text-amber-400">
                <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                Suspicious
              </div>
              <div className="mt-1 font-display text-2xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
                {bulkResult.summary.suspiciousCount}
              </div>
            </div>
            <div className="glass-surface rounded-xl p-4">
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                Likely Safe
              </div>
              <div className="mt-1 font-display text-2xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                {bulkResult.summary.safeCount}
              </div>
            </div>
            <div className="glass-surface rounded-xl p-4 col-span-2 sm:col-span-1">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Avg Risk Score</div>
              <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-white">
                {bulkResult.summary.avgRiskScore}
                <span className="text-xs font-normal text-slate-400">/100</span>
              </div>
            </div>
          </div>

          {/* Filter & Export Controls */}
          <div className="glass-surface rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-1 flex-wrap items-center gap-2.5 min-w-[240px]">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter by domain, URL, or signature..."
                    aria-label="Filter bulk scan results"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-blue-500 focus:outline-none"
                  />
                </div>

                <select
                  value={classificationFilter}
                  onChange={(e) => setClassificationFilter(e.target.value as 'all' | ThreatClassification | 'invalid')}
                  aria-label="Filter by classification"
                  className="rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 focus:border-blue-500 focus:outline-none cursor-pointer"
                >
                  <option value="all">All Verdicts ({bulkResult.results.length})</option>
                  <option value="Likely Phishing">Likely Phishing ({bulkResult.summary.phishingCount})</option>
                  <option value="Suspicious">Suspicious ({bulkResult.summary.suspiciousCount})</option>
                  <option value="Likely Safe">Likely Safe ({bulkResult.summary.safeCount})</option>
                  {bulkResult.summary.invalidCount > 0 && (
                    <option value="invalid">Invalid Syntax ({bulkResult.summary.invalidCount})</option>
                  )}
                </select>

                <select
                  value={sortOrder}
                  onChange={(e) => setSortOrder(e.target.value as 'order' | 'risk-desc' | 'risk-asc')}
                  aria-label="Sort results"
                  className="rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 focus:border-blue-500 focus:outline-none cursor-pointer"
                >
                  <option value="risk-desc">Highest Risk First</option>
                  <option value="risk-asc">Lowest Risk First</option>
                  <option value="order">Input Order</option>
                </select>
              </div>

              <button
                type="button"
                onClick={handleExportCsv}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/50 hover:text-slate-900 dark:hover:text-white cursor-pointer whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Export CSV</span>
              </button>
            </div>

            {/* Bulk Table */}
            <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800/80">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-[#070B14] text-[11px] font-semibold text-slate-600 dark:text-slate-400">
                    <th className="py-3 px-3.5 w-10">#</th>
                    <th className="py-3 px-3.5">URL / Domain</th>
                    <th className="py-3 px-3.5">Protocol &amp; Root Host</th>
                    <th className="py-3 px-3.5">Phishing Signatures</th>
                    <th className="py-3 px-3.5">Classification</th>
                    <th className="py-3 px-3.5 text-right">Risk Score</th>
                    <th className="py-3 px-3.5 text-right">Confidence</th>
                    <th className="py-3 px-3.5 text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                  {filteredBulkRows.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                        No URLs match the current filter criteria.
                      </td>
                    </tr>
                  ) : (
                    filteredBulkRows.map((row) => {
                      const vis = getClassificationVisuals(row.classification);
                      const isSelected = selectedRowIndex === row.index;
                      const visibleSigs = row.signaturesMatched.slice(0, 3);
                      const extraSigs = Math.max(0, row.signaturesMatched.length - 3);

                      return (
                        <tr
                          key={row.index}
                          className={`transition-colors ${
                            isSelected
                              ? 'bg-blue-50/70 dark:bg-blue-600/10'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/30'
                          }`}
                        >
                          <td className="py-3 px-3.5 font-mono tabular-nums text-slate-500">
                            {row.index + 1}
                          </td>
                          <td className="py-3 px-3.5 max-w-[260px]">
                            <div className="font-mono text-slate-900 dark:text-slate-100 truncate" title={row.normalizedUrl}>
                              {row.input}
                            </div>
                            {row.brandImpersonation && (
                              <div className="mt-0.5 text-[11px] text-rose-600 dark:text-rose-400 font-medium">
                                Target mimicry: {row.brandImpersonation}
                              </div>
                            )}
                            {!row.valid && row.error && (
                              <div className="mt-0.5 text-[11px] text-rose-600 dark:text-rose-400">
                                {row.error}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-3.5 font-mono">
                            {row.valid ? (
                              <div className="flex flex-col">
                                <span className="text-slate-800 dark:text-slate-200">{row.domain}</span>
                                <span
                                  className={`text-[11px] uppercase ${
                                    row.protocol === 'https'
                                      ? 'text-emerald-600 dark:text-emerald-400'
                                      : 'text-rose-600 dark:text-rose-400'
                                  }`}
                                >
                                  {row.protocol} · {row.subdomainCount} sub
                                </span>
                              </div>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                          <td className="py-3 px-3.5">
                            {row.signaturesMatched.length > 0 ? (
                              <div className="flex flex-wrap gap-1">
                                {visibleSigs.map((sig) => (
                                  <span
                                    key={sig}
                                    className="rounded border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-800/80 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap"
                                  >
                                    {sig}
                                  </span>
                                ))}
                                {extraSigs > 0 && (
                                  <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 px-1 py-0.5">
                                    +{extraSigs}
                                  </span>
                                )}
                              </div>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-[11px] text-emerald-600 dark:text-emerald-400">
                                <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                                Clean
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-3.5 whitespace-nowrap">
                            {row.valid ? (
                              <span className={`font-semibold ${vis.textClass}`}>
                                {row.classification}
                              </span>
                            ) : (
                              <span className="text-slate-500">Invalid</span>
                            )}
                          </td>
                          <td className="py-3 px-3.5 text-right font-mono tabular-nums font-semibold">
                            {row.valid ? (
                              <span className={vis.textClass}>{row.riskScore.toFixed(1)}</span>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                          <td className="py-3 px-3.5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                            {row.valid ? `${row.confidence.toFixed(1)}%` : '—'}
                          </td>
                          <td className="py-3 px-3.5 text-right">
                            {row.valid && row.explanation ? (
                              <button
                                type="button"
                                onClick={() =>
                                  setSelectedRowIndex(isSelected ? null : row.index)
                                }
                                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                                  isSelected
                                    ? 'border-blue-500 bg-blue-600 text-white'
                                    : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-blue-500/50'
                                }`}
                              >
                                <Eye className="h-3 w-3" aria-hidden="true" />
                                <span>{isSelected ? 'Viewing' : 'Inspect'}</span>
                              </button>
                            ) : (
                              <span className="text-[11px] text-slate-400">N/A</span>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Selected Row Forensic Deep-Dive */}
          {selectedBulkRow && selectedBulkRow.valid && selectedBulkRow.explanation && (
            <ExplainableResultPanel
              moduleLabel={`Bulk Scan Row #${selectedBulkRow.index + 1}`}
              target={selectedBulkRow.normalizedUrl}
              explanation={selectedBulkRow.explanation}
              timestamp={selectedBulkRow.createdAt}
              analyst={user}
              extraNotes={[
                { label: 'Domain / Protocol', value: `${selectedBulkRow.domain} (${selectedBulkRow.protocol.toUpperCase()})` },
                { label: 'Signatures', value: selectedBulkRow.signaturesMatched.join(', ') || 'None' },
                { label: 'Entropy', value: `${selectedBulkRow.entropy} bits` },
              ]}
            />
          )}
        </div>
      )}
    </div>
  );
}
