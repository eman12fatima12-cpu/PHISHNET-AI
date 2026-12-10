import { Fragment, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileSearch,
  FileSpreadsheet,
  Layers,
  Loader2,
  Mail,
  Play,
  ShieldAlert,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  BatchEmailAnalyzeResponse,
  BatchEmailQueueItem,
  EmailAnalysisResult,
  TfidfTokenInspection,
  ThreatClassification,
  UserProfile,
} from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { ExplainableResultPanel, getClassificationVisuals } from '../ExplainableResultPanel';

interface EmailScannerViewProps {
  token: string;
  user: UserProfile | null;
}

const PHISHING_PRESET = {
  subject: 'Immediate Password Expiration Action Required',
  sender: 'PayPal Support <security@paypa1-support-verify.xyz>',
  replyTo: 'collect-auth@proton-drop.tk',
  body: 'Your campus and PayPal linked account has been temporarily limited due to unusual sign-in activity. Verify your identity and password within 24 hours at http://192.168.44.12/paypal-login or permanent account suspension will occur.',
};

const BEC_PRESET = {
  subject: 'Confidential Wire Transfer Approval Needed ASAP',
  sender: 'Director Office <director.exec@gmail-private-desk.com>',
  replyTo: 'director.exec@gmail-private-desk.com',
  body: 'Are you at your desk right now? I am in a confidential board meeting and need an urgent vendor wire transfer of $4,850 processed today. Please purchase five $100 Apple gift cards if the bank wire closes.',
};

const SAFE_PRESET = {
  subject: 'CS402 Information Security Lab 5 Posted',
  sender: 'Prof. Morgan <prof.morgan@university.edu>',
  replyTo: 'prof.morgan@university.edu',
  body: 'Hello class, Lab 5 instructions covering TLS certificate validation, TF-IDF vectorization, and SQL parameterization are posted on the official course portal https://owasp.org/www-project-top-ten/. Office hours remain Thursday at 2 PM in Hall 310.',
};

const SAMPLE_BATCH_ITEMS: Array<{
  sourceName: string;
  subject: string;
  sender: string;
  replyTo: string;
  content: string;
}> = [
  {
    sourceName: 'sample-01-credential.eml',
    subject: PHISHING_PRESET.subject,
    sender: PHISHING_PRESET.sender,
    replyTo: PHISHING_PRESET.replyTo,
    content: PHISHING_PRESET.body,
  },
  {
    sourceName: 'sample-02-bec-wire.eml',
    subject: BEC_PRESET.subject,
    sender: BEC_PRESET.sender,
    replyTo: BEC_PRESET.replyTo,
    content: BEC_PRESET.body,
  },
  {
    sourceName: 'sample-03-course-lab.eml',
    subject: SAFE_PRESET.subject,
    sender: SAFE_PRESET.sender,
    replyTo: SAFE_PRESET.replyTo,
    content: SAFE_PRESET.body,
  },
  {
    sourceName: 'sample-04-invoice-alert.csv',
    subject: 'Overdue Cloud Storage Renewal Notice',
    sender: 'Billing Desk <notices@cloud-billing-support.top>',
    replyTo: 'settlement@external-pay-help.tk',
    content:
      'Your institutional cloud backup subscription failed auto-renewal. Confirm card details within 12 hours at http://cloud-billing-support.top/renew-session to prevent data deletion.',
  },
];

function parseCsvMatrix(csvText: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < csvText.length; i++) {
    const ch = csvText[i];
    const next = csvText[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

function parseRawEmlHeaders(raw: string): {
  subject: string;
  sender: string;
  replyTo: string;
  content: string;
} {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  let subject = '';
  let sender = '';
  let replyTo = '';
  let headerDone = false;
  const bodyLines: string[] = [];

  for (const line of lines) {
    if (!headerDone) {
      if (line.trim() === '') {
        headerDone = true;
        continue;
      }
      const lower = line.toLowerCase();
      if (lower.startsWith('subject:')) {
        subject = line.slice(8).trim();
        continue;
      }
      if (lower.startsWith('from:')) {
        sender = line.slice(5).trim();
        continue;
      }
      if (lower.startsWith('reply-to:')) {
        replyTo = line.slice(9).trim();
        continue;
      }
      // Keep non-header lines if no standard headers preceded body
      if (!/^[a-z0-9-]+:/i.test(line)) {
        headerDone = true;
        bodyLines.push(line);
      }
    } else {
      bodyLines.push(line);
    }
  }

  const extractedBody = bodyLines.join('\n').trim();
  return {
    subject,
    sender,
    replyTo,
    content: extractedBody.length >= 6 ? extractedBody : raw.trim(),
  };
}

function parseCsvToBatchItems(csvText: string, fileName: string): BatchEmailQueueItem[] {
  const matrix = parseCsvMatrix(csvText);
  if (matrix.length === 0) return [];

  const firstRowLower = matrix[0].map((c) => c.trim().toLowerCase().replace(/[\s_-]+/g, ''));
  const hasHeader = firstRowLower.some((h) =>
    ['subject', 'sender', 'from', 'replyto', 'content', 'body', 'email', 'message', 'text'].includes(h)
  );

  const findIdx = (names: string[]) => firstRowLower.findIndex((h) => names.includes(h));
  const subjIdx = hasHeader ? findIdx(['subject', 'title']) : -1;
  const senderIdx = hasHeader ? findIdx(['sender', 'from', 'fromemail']) : -1;
  const replyIdx = hasHeader ? findIdx(['replyto', 'reply']) : -1;
  const bodyIdx = hasHeader
    ? findIdx(['content', 'body', 'email', 'message', 'text', 'raw'])
    : 0;

  const startRow = hasHeader ? 1 : 0;
  const items: BatchEmailQueueItem[] = [];

  for (let i = startRow; i < matrix.length; i++) {
    const row = matrix[i];
    const resolvedBodyIdx = bodyIdx >= 0 ? bodyIdx : row.length - 1;
    const rawContent = (row[resolvedBodyIdx] || row.join(' ')).trim();
    const subject = subjIdx >= 0 ? (row[subjIdx] || '').trim() : '';
    const sender = senderIdx >= 0 ? (row[senderIdx] || '').trim() : '';
    const replyTo = replyIdx >= 0 ? (row[replyIdx] || '').trim() : '';

    if (rawContent.length < 6 && subject.length < 6) continue;

    items.push({
      queueId: `q-${Date.now()}-${i}-${Math.random().toString(36).slice(2, 6)}`,
      sourceName: `${fileName}#row${i + 1}`,
      subject,
      sender,
      replyTo,
      content: rawContent,
      status: 'queued',
    });
  }

  return items;
}

function renderHighlightedBody(text: string, urgencySignals: string[], extractedLinks: string[]) {
  const terms = Array.from(
    new Set([
      ...urgencySignals,
      ...extractedLinks,
      'password',
      'verify',
      'credentials',
      'gift card',
      'wire transfer',
      'pin',
      'ssn',
      'otp',
    ])
  )
    .filter((t) => t.length >= 3)
    .sort((a, b) => b.length - a.length);

  if (terms.length === 0) {
    return <span>{text}</span>;
  }

  const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);

  return parts.map((part, idx) => {
    const lower = part.toLowerCase();
    const isLink = extractedLinks.some((l) => l.toLowerCase() === lower);
    const isUrgency = urgencySignals.some((u) => u.toLowerCase() === lower);
    const isKeyword = terms.some((t) => t.toLowerCase() === lower);

    if (isLink) {
      return (
        <mark
          key={idx}
          className="rounded bg-amber-200/80 dark:bg-amber-500/25 px-1 text-amber-950 dark:text-amber-200 underline decoration-amber-500/60"
        >
          {part}
        </mark>
      );
    }
    if (isUrgency || isKeyword) {
      return (
        <mark
          key={idx}
          className="rounded bg-rose-200/80 dark:bg-rose-500/25 px-1 text-rose-950 dark:text-rose-200 font-medium"
        >
          {part}
        </mark>
      );
    }
    return <Fragment key={idx}>{part}</Fragment>;
  });
}

function EmailInspectionDetails({
  result,
  user,
  tokenFilter,
  onTokenFilterChange,
  onExportJson,
}: {
  result: EmailAnalysisResult;
  user: UserProfile | null;
  tokenFilter: 'all' | 'phishing' | 'safe';
  onTokenFilterChange: (next: 'all' | 'phishing' | 'safe') => void;
  onExportJson: (item: EmailAnalysisResult) => void;
}) {
  const filteredTokens: TfidfTokenInspection[] = (result.tfidfTokens || []).filter((t) => {
    if (tokenFilter === 'phishing') return t.direction === 'phishing';
    if (tokenFilter === 'safe') return t.direction === 'safe';
    return true;
  });

  return (
    <div className="space-y-5">
      {/* Telemetry & Header Integrity */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 glass-surface rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">Header &amp; Spoofing Audit</h3>
            <button
              type="button"
              onClick={() => onExportJson(result)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export JSON
            </button>
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
              <span className="text-slate-500 dark:text-slate-400">Reply-To Domain Mismatch</span>
              <span
                className={`font-mono font-semibold ${
                  result.headerChecks?.replyToMismatch
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {result.headerChecks?.replyToMismatch ? 'Detected' : 'Aligned / N/A'}
              </span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
              <span className="text-slate-500 dark:text-slate-400">Suspicious Sender Domain</span>
              <span
                className={`font-mono font-semibold ${
                  result.headerChecks?.suspiciousSenderDomain
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {result.headerChecks?.suspiciousSenderDomain ? 'Flagged' : 'Nominal'}
              </span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-200 dark:border-slate-800/70">
              <span className="text-slate-500 dark:text-slate-400">Display Name Spoofing</span>
              <span
                className={`font-mono font-semibold ${
                  result.headerChecks?.displayNameSpoof
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-slate-700 dark:text-slate-300'
                }`}
              >
                {result.headerChecks?.displayNameSpoof ? 'Suspected' : 'None'}
              </span>
            </div>
            {result.headerChecks?.notes.map((note, idx) => (
              <p key={idx} className="text-slate-600 dark:text-slate-400 leading-relaxed pt-1">
                {note}
              </p>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 glass-surface rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Extracted Signal &amp; Content Telemetry
          </h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
              <div className="text-slate-500 dark:text-slate-400">Words</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                {result.emailStats?.wordCount ?? '—'}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
              <div className="text-slate-500 dark:text-slate-400">Uppercase %</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                {result.emailStats ? `${result.emailStats.uppercaseRatio}%` : '—'}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
              <div className="text-slate-500 dark:text-slate-400">Urgency Cues</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-rose-600 dark:text-rose-400">
                {result.urgencySignals.length}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
              <div className="text-slate-500 dark:text-slate-400">Embedded Links</div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-600 dark:text-amber-400">
                {result.extractedLinks.length}
              </div>
            </div>
          </div>

          {result.extractedLinkRisks && result.extractedLinkRisks.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Embedded Link Risk Previews (Evaluated Statically)
              </div>
              <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60">
                {result.extractedLinkRisks.map((lnk, i) => {
                  const vis = getClassificationVisuals(lnk.classification);
                  return (
                    <div key={i} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                      <span className="font-mono text-slate-700 dark:text-slate-300 truncate">{lnk.url}</span>
                      <span className={`font-mono tabular-nums font-semibold shrink-0 ${vis.textClass}`}>
                        {lnk.classification} ({lnk.riskScore})
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Inline Highlighted Email Body Inspector */}
      {result.bodyFull && (
        <div className="glass-surface rounded-xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FileSearch className="h-4 w-4 text-blue-600 dark:text-cyan-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Inline Threat Phrase Highlighter
              </h3>
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Highlights urgency/credential cues and embedded URLs safely as text
            </span>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/80 p-4 font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
            {renderHighlightedBody(result.bodyFull, result.urgencySignals, result.extractedLinks)}
          </div>
        </div>
      )}

      {/* TF-IDF Feature Inspection Table */}
      {result.tfidfTokens && result.tfidfTokens.length > 0 && (
        <div className="glass-surface rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-violet-600 dark:text-violet-400" aria-hidden="true" />
              <div>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  TF-IDF Vocabulary &amp; Logistic Regression Inspection
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Live term frequency (TF), inverse document frequency (IDF), and model weights for tokens extracted from this email.
                </p>
              </div>
            </div>

            <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
              {(['all', 'phishing', 'safe'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => onTokenFilterChange(tab)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium capitalize transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    tokenFilter === tab
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {tab === 'all' ? 'All Tokens' : tab === 'phishing' ? 'Phishing Cues' : 'Safe Cues'}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Token / Bigram</th>
                  <th className="py-2 pr-4 font-medium text-right">Sublinear TF</th>
                  <th className="py-2 pr-4 font-medium text-right">IDF</th>
                  <th className="py-2 pr-4 font-medium text-right">Normalized TF-IDF</th>
                  <th className="py-2 pr-4 font-medium text-right">LR Weight</th>
                  <th className="py-2 pr-4 font-medium text-right">Impact</th>
                  <th className="py-2 font-medium text-right">Signal</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {filteredTokens.map((tok) => (
                  <tr key={tok.token} className="hover:bg-slate-100/70 dark:hover:bg-slate-900/40">
                    <td className="py-2.5 pr-4 font-mono font-medium text-slate-900 dark:text-slate-100">
                      {tok.token}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {tok.tf}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {tok.idf}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-cyan-700 dark:text-cyan-400">
                      {tok.tfidfScore}
                    </td>
                    <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {tok.lrWeight >= 0 ? `+${tok.lrWeight}` : tok.lrWeight}
                    </td>
                    <td
                      className={`py-2.5 pr-4 text-right font-mono tabular-nums font-semibold ${
                        tok.contribution >= 0
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {tok.contribution >= 0 ? `+${tok.contribution}` : tok.contribution}
                    </td>
                    <td className="py-2.5 text-right">
                      {tok.direction === 'phishing' ? (
                        <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          Phishing
                        </span>
                      ) : tok.direction === 'safe' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Safe
                        </span>
                      ) : (
                        <span className="text-slate-400">Neutral</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <ExplainableResultPanel
        moduleLabel="Email Phishing Detector"
        target={`Subject: ${result.subject} | From: ${result.sender}`}
        explanation={result.explanation}
        timestamp={result.createdAt}
        analyst={user}
        extraNotes={[
          { label: 'Extracted Links', value: result.extractedLinks.join(', ') || 'None' },
          { label: 'Urgency Indicators', value: result.urgencySignals.join(', ') || 'None' },
          { label: 'Header Notes', value: result.headerChecks?.notes.join(' ') || 'N/A' },
        ]}
      />
    </div>
  );
}

export function EmailScannerView({ token, user }: EmailScannerViewProps) {
  const [scanMode, setScanMode] = useState<'single' | 'batch'>('single');

  // Single Email Scanner State
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [content, setContent] = useState('');
  const [fileName, setFileName] = useState<string | null>(null);
  const [tokenFilter, setTokenFilter] = useState<'all' | 'phishing' | 'safe'>('all');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  // Batch CSV/EML Queue State
  const [batchQueue, setBatchQueue] = useState<BatchEmailQueueItem[]>([]);
  const [batchRunning, setBatchRunning] = useState(false);
  const [batchError, setBatchError] = useState<string | null>(null);
  const [batchFilter, setBatchFilter] = useState<'all' | ThreatClassification>('all');
  const [selectedQueueId, setSelectedQueueId] = useState<string | null>(null);
  const batchFileRef = useRef<HTMLInputElement>(null);

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) return;

    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.txt') && !lower.endsWith('.eml')) {
      setError('Only plain-text .txt or .eml files are permitted for safe email inspection.');
      return;
    }
    if (file.size > 250_000) {
      setError('File exceeds the 250 KB maximum safe limit.');
      return;
    }

    try {
      const text = await file.text();
      setFileName(file.name);
      setContent(text);
    } catch {
      setError('Failed to read the uploaded text file.');
    }
  }

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<EmailAnalysisResult>('/api/analyze/email', {
        method: 'POST',
        token,
        body: { subject, sender, replyTo, content },
      });
      setResult(res);
      setTokenFilter('all');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Email analysis failed.');
    } finally {
      setLoading(false);
    }
  }

  function loadPreset(preset: typeof PHISHING_PRESET) {
    setSubject(preset.subject);
    setSender(preset.sender);
    setReplyTo(preset.replyTo);
    setContent(preset.body);
    setFileName(null);
    setError(null);
  }

  function exportJson(item: EmailAnalysisResult) {
    const blob = new Blob([JSON.stringify(item, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phishnet-email-scan-${item.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleBatchFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    setBatchError(null);
    const files = Array.from(e.target.files || []);
    if (files.length === 0) return;

    const added: BatchEmailQueueItem[] = [];
    for (const file of files) {
      const lower = file.name.toLowerCase();
      if (!lower.endsWith('.csv') && !lower.endsWith('.eml') && !lower.endsWith('.txt')) {
        setBatchError(`Unsupported file "${file.name}". Upload .csv, .eml, or .txt files only.`);
        continue;
      }
      if (file.size > 500_000) {
        setBatchError(`File "${file.name}" exceeds the 500 KB batch import limit.`);
        continue;
      }

      const text = await file.text();
      if (lower.endsWith('.csv')) {
        const parsed = parseCsvToBatchItems(text, file.name);
        if (parsed.length === 0) {
          setBatchError(`No valid email rows found in CSV file "${file.name}".`);
        } else {
          added.push(...parsed);
        }
      } else {
        const parsedEml = parseRawEmlHeaders(text);
        added.push({
          queueId: `q-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          sourceName: file.name,
          subject: parsedEml.subject,
          sender: parsedEml.sender,
          replyTo: parsedEml.replyTo,
          content: parsedEml.content,
          status: 'queued',
        });
      }
    }

    if (added.length > 0) {
      setBatchQueue((prev) => [...prev, ...added].slice(0, 100));
    }
    e.target.value = '';
  }

  function handleLoadSampleBatch() {
    setBatchError(null);
    const stamp = Date.now();
    const mapped: BatchEmailQueueItem[] = SAMPLE_BATCH_ITEMS.map((s, idx) => ({
      queueId: `sample-${stamp}-${idx}`,
      sourceName: s.sourceName,
      subject: s.subject,
      sender: s.sender,
      replyTo: s.replyTo,
      content: s.content,
      status: 'queued',
    }));
    setBatchQueue(mapped);
    setSelectedQueueId(null);
    setBatchFilter('all');
  }

  async function handleRunBatchQueue() {
    const pending = batchQueue.filter((q) => q.status === 'queued' || q.status === 'error');
    if (pending.length === 0) return;

    setBatchError(null);
    setBatchRunning(true);
    let firstCompletedId: string | null = selectedQueueId;

    try {
      const chunkSize = 20;
      for (let offset = 0; offset < pending.length; offset += chunkSize) {
        const chunk = pending.slice(offset, offset + chunkSize);
        const chunkIds = new Set(chunk.map((c) => c.queueId));

        setBatchQueue((prev) =>
          prev.map((q) => (chunkIds.has(q.queueId) ? { ...q, status: 'scanning', error: undefined } : q))
        );

        const response = await apiRequest<BatchEmailAnalyzeResponse>('/api/analyze/email/batch', {
          method: 'POST',
          token,
          body: {
            items: chunk.map((c) => ({
              subject: c.subject,
              sender: c.sender,
              replyTo: c.replyTo,
              content: c.content,
            })),
          },
        });

        const resultByIdx = new Map<number, EmailAnalysisResult>();
        for (const r of response.results) {
          resultByIdx.set(r.index, r.result);
        }
        const errorByIdx = new Map<number, string>();
        for (const errItem of response.errors) {
          errorByIdx.set(errItem.index, errItem.error);
        }

        setBatchQueue((prev) =>
          prev.map((q) => {
            const idxInChunk = chunk.findIndex((c) => c.queueId === q.queueId);
            if (idxInChunk === -1) return q;
            const resItem = resultByIdx.get(idxInChunk);
            if (resItem) {
              if (!firstCompletedId) firstCompletedId = q.queueId;
              return { ...q, status: 'completed', result: resItem, error: undefined };
            }
            const errText = errorByIdx.get(idxInChunk) || 'Sample rejected during analysis.';
            return { ...q, status: 'error', error: errText };
          })
        );
      }

      if (firstCompletedId) {
        setSelectedQueueId(firstCompletedId);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Batch email scan failed.';
      setBatchError(msg);
      setBatchQueue((prev) =>
        prev.map((q) => (q.status === 'scanning' ? { ...q, status: 'error', error: msg } : q))
      );
    } finally {
      setBatchRunning(false);
    }
  }

  function exportBatchCsv() {
    const completed = batchQueue.filter((q) => q.status === 'completed' && q.result);
    if (completed.length === 0) return;

    const escapeCsv = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
    const header = [
      'Source',
      'Subject',
      'Sender',
      'Classification',
      'RiskScore',
      'Confidence',
      'UrgencyCues',
      'LinksFound',
      'ReplyToMismatch',
    ];
    const rows = completed.map((q) => {
      const r = q.result!;
      return [
        escapeCsv(q.sourceName),
        escapeCsv(r.subject),
        escapeCsv(r.sender),
        escapeCsv(r.explanation.classification),
        r.explanation.riskScore,
        r.explanation.confidence,
        r.urgencySignals.length,
        r.extractedLinks.length,
        r.headerChecks?.replyToMismatch ? 'Yes' : 'No',
      ].join(',');
    });

    const csv = [header.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phishnet-batch-email-report-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const completedItems = batchQueue.filter((q) => q.status === 'completed' && q.result);
  const queuedCount = batchQueue.filter((q) => q.status === 'queued' || q.status === 'error').length;
  const phishingCount = completedItems.filter(
    (q) => q.result?.explanation.classification === 'Likely Phishing'
  ).length;
  const suspiciousCount = completedItems.filter(
    (q) => q.result?.explanation.classification === 'Suspicious'
  ).length;
  const safeCount = completedItems.filter(
    (q) => q.result?.explanation.classification === 'Likely Safe'
  ).length;

  const filteredBatchQueue = batchQueue.filter((q) => {
    if (batchFilter === 'all') return true;
    return q.result?.explanation.classification === batchFilter;
  });

  const selectedBatchItem = batchQueue.find((q) => q.queueId === selectedQueueId && q.result);

  return (
    <div className="space-y-6">
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-600/15 border border-blue-500/30">
              <Mail className="h-5 w-5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                AI Email Phishing Detector &amp; TF-IDF Inspector
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Inspect individual emails or run a batch CSV / EML triage queue with live TF-IDF weights and spoofing checks.
              </p>
            </div>
          </div>

          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setScanMode('single')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                scanMode === 'single'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Mail className="h-3.5 w-3.5" aria-hidden="true" />
              Single Email
            </button>
            <button
              type="button"
              onClick={() => setScanMode('batch')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                scanMode === 'batch'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              Batch CSV / EML Queue
            </button>
          </div>
        </div>

        {scanMode === 'single' ? (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-200 dark:border-slate-800/70">
              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Quick Evaluation Samples</span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => loadPreset(PHISHING_PRESET)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-rose-500/50 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Credential Phishing
                </button>
                <button
                  type="button"
                  onClick={() => loadPreset(BEC_PRESET)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-amber-500/50 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Executive BEC Spoof
                </button>
                <button
                  type="button"
                  onClick={() => loadPreset(SAFE_PRESET)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-emerald-500/50 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Legitimate Academic
                </button>
              </div>
            </div>

            <form onSubmit={handleAnalyze} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-1.5">
                  <label htmlFor="email-subject" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Email Subject (optional)
                  </label>
                  <input
                    id="email-subject"
                    type="text"
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    placeholder="Urgent: Verify your account"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="email-sender" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    From / Sender Address (optional)
                  </label>
                  <input
                    id="email-sender"
                    type="text"
                    value={sender}
                    onChange={(e) => setSender(e.target.value)}
                    placeholder="support@example-domain.com"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="email-replyto" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Reply-To Header (optional)
                  </label>
                  <input
                    id="email-replyto"
                    type="text"
                    value={replyTo}
                    onChange={(e) => setReplyTo(e.target.value)}
                    placeholder="replies@domain.com"
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-2.5 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="email-body" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Email Content or Raw `.txt` Body
                  </label>
                  <div className="flex items-center gap-3">
                    {fileName && <span className="text-xs text-cyan-600 dark:text-cyan-400">Loaded: {fileName}</span>}
                    <input
                      ref={fileRef}
                      type="file"
                      accept=".txt,.eml,text/plain"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                    <button
                      type="button"
                      onClick={() => fileRef.current?.click()}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400 hover:text-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                      Upload .TXT File
                    </button>
                  </div>
                </div>
                <textarea
                  id="email-body"
                  rows={7}
                  required
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  placeholder="Paste the email text here (Subject:, From:, Reply-To:, and message body)..."
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-800 bg-white dark:bg-[#070B14] px-3.5 py-3 font-mono text-xs leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
                />
              </div>

              {error && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                  {error}
                </div>
              )}

              <div className="flex items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setSubject('');
                    setSender('');
                    setReplyTo('');
                    setContent('');
                    setFileName(null);
                    setResult(null);
                    setError(null);
                  }}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Clear
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="rounded-lg bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {loading ? 'Analyzing Email...' : 'Run Email Phishing Scan'}
                </button>
              </div>
            </form>
          </>
        ) : (
          /* BATCH CSV / EML QUEUE MODE */
          <div className="space-y-4 pt-1 border-t border-slate-200 dark:border-slate-800/70">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-slate-600 dark:text-slate-400">
                Upload a `.csv` file (columns: `subject`, `sender`, `reply_to`, `content`) or select multiple `.eml`/`.txt` files (up to 100 queued items, scanned in chunks of 20).
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={batchFileRef}
                  type="file"
                  accept=".csv,.eml,.txt,text/csv,text/plain"
                  multiple
                  onChange={handleBatchFileUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => batchFileRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <FileSpreadsheet className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                  Import CSV / EML Files
                </button>
                <button
                  type="button"
                  onClick={handleLoadSampleBatch}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-transparent px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-cyan-500/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Load Sample Batch
                </button>
              </div>
            </div>

            {batchError && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-50 dark:bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300">
                {batchError}
              </div>
            )}

            {batchQueue.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-800 bg-slate-50/70 dark:bg-[#070B14]/50 p-8 text-center space-y-2">
                <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                  No emails in the batch triage queue yet
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Import a CSV dataset or multiple `.eml` files above, or load the 4-email demonstration batch to run bulk TF-IDF classification.
                </p>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
                    <div className="text-slate-500 dark:text-slate-400">Total Queued</div>
                    <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                      {batchQueue.length}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
                    <div className="text-slate-500 dark:text-slate-400">Likely Phishing</div>
                    <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-rose-600 dark:text-rose-400">
                      {phishingCount}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
                    <div className="text-slate-500 dark:text-slate-400">Suspicious</div>
                    <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-600 dark:text-amber-400">
                      {suspiciousCount}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
                    <div className="text-slate-500 dark:text-slate-400">Likely Safe</div>
                    <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
                      {safeCount}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
                    {(['all', 'Likely Phishing', 'Suspicious', 'Likely Safe'] as const).map((tab) => (
                      <button
                        key={tab}
                        type="button"
                        onClick={() => setBatchFilter(tab)}
                        className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          batchFilter === tab
                            ? 'bg-blue-600 text-white'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                        }`}
                      >
                        {tab === 'all' ? 'All Queued' : tab}
                      </button>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {completedItems.length > 0 && (
                      <button
                        type="button"
                        onClick={exportBatchCsv}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/60 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <Download className="h-3.5 w-3.5" aria-hidden="true" />
                        Export Batch CSV
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={batchRunning}
                      onClick={() => {
                        setBatchQueue([]);
                        setSelectedQueueId(null);
                        setBatchError(null);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-rose-600 dark:hover:text-rose-400 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Clear Queue
                    </button>
                    <button
                      type="button"
                      disabled={batchRunning || queuedCount === 0}
                      onClick={handleRunBatchQueue}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {batchRunning ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <Play className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {batchRunning
                        ? 'Scanning Queue...'
                        : `Scan Queued (${queuedCount})`}
                    </button>
                  </div>
                </div>

                <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 dark:bg-[#070B14]/80 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <tr>
                        <th className="py-2.5 px-3 font-medium">Source</th>
                        <th className="py-2.5 px-3 font-medium">Subject &amp; Sender</th>
                        <th className="py-2.5 px-3 font-medium">Queue Status</th>
                        <th className="py-2.5 px-3 font-medium text-right">Risk Score</th>
                        <th className="py-2.5 px-3 font-medium text-right">Confidence</th>
                        <th className="py-2.5 px-3 font-medium text-right">Inspect</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                      {filteredBatchQueue.map((item) => {
                        const cls = item.result?.explanation.classification;
                        const vis = cls ? getClassificationVisuals(cls) : null;
                        const isSelected = item.queueId === selectedQueueId;
                        return (
                          <tr
                            key={item.queueId}
                            onClick={() => item.result && setSelectedQueueId(item.queueId)}
                            className={`transition-colors ${
                              item.result ? 'cursor-pointer' : ''
                            } ${
                              isSelected
                                ? 'bg-blue-50/80 dark:bg-blue-950/30'
                                : 'hover:bg-slate-50 dark:hover:bg-slate-900/40'
                            }`}
                          >
                            <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              {item.sourceName}
                            </td>
                            <td className="py-2.5 px-3 max-w-xs">
                              <div className="font-medium text-slate-900 dark:text-white truncate">
                                {item.result?.subject || item.subject || '(No Subject)'}
                              </div>
                              <div className="text-slate-500 dark:text-slate-400 truncate">
                                {item.result?.sender || item.sender || 'Unknown sender'}
                              </div>
                              {item.error && (
                                <div className="text-rose-600 dark:text-rose-400 mt-0.5">{item.error}</div>
                              )}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              {item.status === 'completed' && cls && vis ? (
                                <span className={`inline-flex items-center gap-1.5 font-medium ${vis.textClass}`}>
                                  {cls === 'Likely Phishing' ? (
                                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                                  ) : cls === 'Suspicious' ? (
                                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                                  ) : (
                                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                  {cls}
                                </span>
                              ) : item.status === 'scanning' ? (
                                <span className="inline-flex items-center gap-1.5 text-blue-600 dark:text-blue-400">
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                                  Scanning
                                </span>
                              ) : item.status === 'error' ? (
                                <span className="inline-flex items-center gap-1.5 text-rose-600 dark:text-rose-400">
                                  <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                                  Rejected
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-400">
                                  <Clock className="h-3.5 w-3.5" aria-hidden="true" />
                                  Queued
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-3 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-white">
                              {item.result ? `${item.result.explanation.riskScore}/100` : '—'}
                            </td>
                            <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                              {item.result ? `${item.result.explanation.confidence}%` : '—'}
                            </td>
                            <td className="py-2.5 px-3 text-right whitespace-nowrap">
                              {item.result ? (
                                <button
                                  type="button"
                                  onClick={(ev) => {
                                    ev.stopPropagation();
                                    setSelectedQueueId(item.queueId);
                                    setTokenFilter('all');
                                  }}
                                  className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                                >
                                  {isSelected ? 'Inspecting' : 'View TF-IDF'}
                                </button>
                              ) : (
                                <span className="text-slate-400">Pending</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {scanMode === 'single' && result && (
        <EmailInspectionDetails
          result={result}
          user={user}
          tokenFilter={tokenFilter}
          onTokenFilterChange={setTokenFilter}
          onExportJson={exportJson}
        />
      )}

      {scanMode === 'batch' && selectedBatchItem?.result && (
        <div className="space-y-2">
          <div className="flex items-center justify-between px-1 text-xs text-slate-500 dark:text-slate-400">
            <span>
              Inspecting Batch Sample: <strong className="text-slate-800 dark:text-slate-200">{selectedBatchItem.sourceName}</strong>
            </span>
          </div>
          <EmailInspectionDetails
            result={selectedBatchItem.result}
            user={user}
            tokenFilter={tokenFilter}
            onTokenFilterChange={setTokenFilter}
            onExportJson={exportJson}
          />
        </div>
      )}
    </div>
  );
}
