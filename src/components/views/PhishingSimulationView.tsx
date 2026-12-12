import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Award,
  BrainCircuit,
  CheckCircle2,
  ChevronRight,
  Crosshair,
  Eye,
  MailCheck,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ExplainableReport, SimulationStatsResponse } from '../../types/phishnet';
import { apiRequest } from '../../utils/api';
import { getClassificationVisuals } from '../ExplainableResultPanel';

interface PhishingSimulationViewProps {
  token: string;
}

interface SimulationClue {
  id: string;
  label: string;
}

interface SimulationScenario {
  id: string;
  title: string;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  department: string;
  isPhishing: boolean;
  fromDisplay: string;
  fromEmail: string;
  replyToEmail: string;
  authSummary: string;
  subject: string;
  receivedAt: string;
  bodyParagraphs: string[];
  ctaText?: string;
  ctaActualUrl?: string;
  expectedClueIds: string[];
  debriefSummary: string;
  protectiveAction: string;
}

const CLUE_OPTIONS: SimulationClue[] = [
  { id: 'lookalike-domain', label: 'Lookalike / misspelled sender or link domain' },
  { id: 'reply-to-mismatch', label: 'Reply-To header points to an external domain' },
  { id: 'artificial-urgency', label: 'Artificial deadline or threat of suspension' },
  { id: 'credential-prompt', label: 'Requests password, MFA, or OTP verification' },
  { id: 'payment-or-giftcard', label: 'Requests wire transfer, fee, or gift cards' },
  { id: 'ip-or-untrusted-url', label: 'Destination URL uses IP address or high-risk TLD' },
];

const SIMULATION_SCENARIOS: SimulationScenario[] = [
  {
    id: 'sim-campus-mfa',
    title: 'IT Helpdesk MFA Token Reset',
    difficulty: 'Beginner',
    department: 'IT & Helpdesk',
    isPhishing: true,
    fromDisplay: 'University IT Security',
    fromEmail: 'helpdesk@campus-sso-verify.tk',
    replyToEmail: 'token-audit@external-drop.xyz',
    authSummary: 'SPF: SoftFail · DKIM: Missing',
    subject: 'URGENT: Campus SSO & Password Expires in 2 Hours',
    receivedAt: 'Today, 09:14 AM',
    bodyParagraphs: [
      'Dear Faculty/Student,',
      'Our identity system detected an expired multi-factor token on your institutional mailbox. Your email and portal access will be automatically locked within 2 hours unless verified.',
      'Confirm your current password and 6-digit MFA code immediately using the verification link below.',
    ],
    ctaText: 'Verify University SSO Account Now',
    ctaActualUrl: 'http://192.0.2.44/campus-sso/login-verify',
    expectedClueIds: ['lookalike-domain', 'reply-to-mismatch', 'artificial-urgency', 'credential-prompt', 'ip-or-untrusted-url'],
    debriefSummary:
      'Classic credential-harvesting spear-phishing: the sender uses a .tk domain instead of .edu, Reply-To redirects to an unrelated domain, the deadline is 2 hours, and the button points to a raw HTTP IP address.',
    protectiveAction: 'Never log in through urgency links; open your university portal manually from a bookmark and verify with IT helpdesk.',
  },
  {
    id: 'sim-bec-director',
    title: 'Executive Wire & Gift Card Request',
    difficulty: 'Intermediate',
    department: 'Executive Office',
    isPhishing: true,
    fromDisplay: 'Dr. H. Siddiqui (Dean Office)',
    fromEmail: 'dean.office@gmail-exec-desk.com',
    replyToEmail: 'private.reply88@proton-drop.tk',
    authSummary: 'SPF: Fail · Domain Mismatch',
    subject: 'Confidential Task — Are you at your desk?',
    receivedAt: 'Today, 10:42 AM',
    bodyParagraphs: [
      'Hi,',
      'I am tied up in an accreditation board meeting and cannot take phone calls right now. We have an urgent vendor appreciation dispatch before noon.',
      'Can you quickly process five $100 Apple gift cards on the department card and email me the voucher codes ASAP? I will reimburse everything this afternoon.',
    ],
    expectedClueIds: ['lookalike-domain', 'reply-to-mismatch', 'artificial-urgency', 'payment-or-giftcard'],
    debriefSummary:
      'Business Email Compromise (BEC) impersonation: the attacker spoofs an executive name from a consumer lookalike domain, forbids phone verification ("cannot take calls"), and asks for untraceable gift card codes.',
    protectiveAction: 'Verify all urgent financial or gift card requests out-of-band by calling the executive on a known directory number.',
  },
  {
    id: 'sim-legit-registrar',
    title: 'Official Transcript Confirmation',
    difficulty: 'Beginner',
    department: 'Admissions & Student Aid',
    isPhishing: false,
    fromDisplay: 'Office of the Registrar',
    fromEmail: 'registrar@university.edu',
    replyToEmail: 'registrar@university.edu',
    authSummary: 'SPF: Pass · DKIM: Valid (.edu)',
    subject: 'Academic Transcript Request #TR-20419 Ready',
    receivedAt: 'Yesterday, 04:15 PM',
    bodyParagraphs: [
      'Hello,',
      'Your official digital transcript request #TR-20419 has been processed. For your security, no attachment or password form is included in this email.',
      'To download your signed PDF copy, sign in directly via your bookmarked Student Self-Service portal at https://portal.university.edu/registrar.',
    ],
    ctaText: 'View Notice on portal.university.edu',
    ctaActualUrl: 'https://portal.university.edu/registrar',
    expectedClueIds: [],
    debriefSummary:
      'Legitimate notification: sent from an authenticated .edu address with aligned Reply-To, calm informational tone, HTTPS destination matching the exact university domain, and zero sensitive credential or payment requests.',
    protectiveAction: 'Even on legitimate notices, using your saved browser bookmark for portal.university.edu is best practice.',
  },
  {
    id: 'sim-hr-payroll',
    title: 'Payroll Direct Deposit Re-Validation',
    difficulty: 'Intermediate',
    department: 'Human Resources',
    isPhishing: true,
    fromDisplay: 'Payroll & Benefits Desk',
    fromEmail: 'hr-alerts@university-payro11-check.xyz',
    replyToEmail: 'hr-alerts@university-payro11-check.xyz',
    authSummary: 'SPF: None · Typosquatted Domain',
    subject: 'Final Reminder: Direct Deposit Hold Notice',
    receivedAt: '2 days ago',
    bodyParagraphs: [
      'Attention Staff Member,',
      'Due to a banking clearing update, your upcoming monthly paycheck cannot be routed unless you re-confirm your employee login and bank routing PIN before 5:00 PM today.',
      'Failure to update will postpone salary disbursement until next month.',
    ],
    ctaText: 'Update Payroll Banking Profile',
    ctaActualUrl: 'https://university-payro11-check.xyz/direct-deposit/auth',
    expectedClueIds: ['lookalike-domain', 'artificial-urgency', 'credential-prompt', 'payment-or-giftcard'],
    debriefSummary:
      'Typosquatting spear-phish: "payro11" replaces "ll" with "11" on an external .xyz domain, threatening delayed salary to coerce credential and bank PIN submission.',
    protectiveAction: 'Only manage direct deposit inside your verified HR intranet portal, never from email links.',
  },
  {
    id: 'sim-legit-it-maint',
    title: 'Scheduled Library Wi-Fi Maintenance',
    difficulty: 'Intermediate',
    department: 'IT & Helpdesk',
    isPhishing: false,
    fromDisplay: 'Campus Network Operations',
    fromEmail: 'noc@university.edu',
    replyToEmail: 'noc@university.edu',
    authSummary: 'SPF: Pass · DKIM: Valid (.edu)',
    subject: 'Maintenance Advisory: Central Library Network Window (Sunday 2–4 AM)',
    receivedAt: '3 days ago',
    bodyParagraphs: [
      'Dear Campus Community,',
      'Network Operations will apply firmware security patches to Central Library access points this Sunday between 02:00 AM and 04:00 AM. Intermittent Wi-Fi drops may occur during the window.',
      'No action is required on your devices. Status updates are published at https://status.university.edu/network.',
    ],
    ctaText: 'Read Network Status Advisory',
    ctaActualUrl: 'https://status.university.edu/network',
    expectedClueIds: [],
    debriefSummary:
      'Legitimate IT advisory: verified .edu domain, zero credential prompts, no artificial panic, and explicitly notes that no user action is required.',
    protectiveAction: 'Legitimate maintenance notices rarely require entering passwords or clicking urgent verification forms.',
  },
  {
    id: 'sim-research-homoglyph',
    title: 'Research Grant Peer-Review Portal',
    difficulty: 'Advanced',
    department: 'Academic Faculty',
    isPhishing: true,
    fromDisplay: 'ORCID Research Review Desk',
    fromEmail: 'editorial@orcid-submission-portal.org',
    replyToEmail: 'submissions-auth@review-gate.top',
    authSummary: 'SPF: Pass (attacker domain) · HTTPS present',
    subject: 'Revision Request: Manuscript ID #SEC-4092 Co-Author Sign-off',
    receivedAt: '4 days ago',
    bodyParagraphs: [
      'Dear Researcher,',
      'Your co-authored manuscript #SEC-4092 has passed initial editorial screening. One co-author institutional verification signature is pending before committee review.',
      'Please authenticate with your institutional email and password on the reviewer portal within 24 hours to prevent automatic withdrawal.',
    ],
    ctaText: 'Complete Reviewer Sign-Off',
    ctaActualUrl: 'https://orcid.org.orcid-submission-portal.org/login/sso',
    expectedClueIds: ['lookalike-domain', 'reply-to-mismatch', 'artificial-urgency', 'credential-prompt'],
    debriefSummary:
      'Subtle Advanced Spear-Phish: notice the destination URL uses HTTPS and puts "orcid.org" as a deceptive subdomain of "orcid-submission-portal.org", while Reply-To routes to ".top" and demands your institutional password.',
    protectiveAction: 'Read URLs right-to-left before the first single "/" to spot domain spoofing disguised behind HTTPS padlocks.',
  },
  {
    id: 'sim-cloud-quota',
    title: 'Cloud Storage Quota Billing Alert',
    difficulty: 'Advanced',
    department: 'Finance & Payroll',
    isPhishing: true,
    fromDisplay: 'AWS Cloud Billing Support',
    fromEmail: 'billing-alerts@aws-quota-settlement.co',
    replyToEmail: 'billing-alerts@aws-quota-settlement.co',
    authSummary: 'SPF: Pass (external .co domain)',
    subject: 'Action Required: Lab S3 Bucket Suspension Notice ($14.80 Unpaid)',
    receivedAt: '5 days ago',
    bodyParagraphs: [
      'Notice to Cloud Administrator,',
      'Automated billing renewal failed for your research cloud storage instance. To avoid permanent snapshot deletion within 6 hours, re-verify the corporate payment card and root console credentials.',
    ],
    ctaText: 'Restore Cloud Billing Access',
    ctaActualUrl: 'https://console.aws.amazon.com.aws-quota-settlement.co/billing',
    expectedClueIds: ['lookalike-domain', 'artificial-urgency', 'credential-prompt', 'payment-or-giftcard'],
    debriefSummary:
      'Deceptive subdomain impersonation: "console.aws.amazon.com" is merely a prefix subdomain of "aws-quota-settlement.co". Combined with a 6-hour deletion threat and root console login ask, this is high-risk phishing.',
    protectiveAction: 'Always navigate directly to console.aws.amazon.com independently to check billing alerts.',
  },
  {
    id: 'sim-docusign-share',
    title: 'Encrypted Salary Schedule Share',
    difficulty: 'Intermediate',
    department: 'Finance & Payroll',
    isPhishing: true,
    fromDisplay: 'DocuSign Secure Viewer',
    fromEmail: 'notify@docusign-file-unlock.xyz',
    replyToEmail: 'docs-collect@mail-relay.tk',
    authSummary: 'SPF: Neutral · High-Risk TLD (.xyz / .tk)',
    subject: 'Document Shared: Q4 Compensation Adjustment Schedule',
    receivedAt: '6 days ago',
    bodyParagraphs: [
      'Finance shared an encrypted confidential compensation PDF with your mailbox.',
      'To decrypt and download the protected document, sign in with your corporate email address and password before link expiration.',
    ],
    ctaText: 'Unlock Encrypted Document',
    ctaActualUrl: 'https://docusign-file-unlock.xyz/viewer?token=8819a',
    expectedClueIds: ['lookalike-domain', 'reply-to-mismatch', 'credential-prompt', 'ip-or-untrusted-url'],
    debriefSummary:
      'Cloud document lure: impersonates DocuSign using ".xyz" and ".tk" domains and tries to trick employees into entering corporate credentials to open a fake salary document.',
    protectiveAction: 'Verify unexpected shared documents with the alleged sender and confirm the domain ends strictly in docusign.com / docusign.net.',
  },
];

export function PhishingSimulationView({ token }: PhishingSimulationViewProps) {
  const [difficultyFilter, setDifficultyFilter] = useState<'All' | 'Beginner' | 'Intermediate' | 'Advanced'>('All');
  const [activeId, setActiveId] = useState<string>(SIMULATION_SCENARIOS[0].id);
  const [selectedClues, setSelectedClues] = useState<string[]>([]);
  const [showRawHeaders, setShowRawHeaders] = useState(true);
  const [hoveredUrl, setHoveredUrl] = useState<string | null>(null);
  const [submittedVerdict, setSubmittedVerdict] = useState<'phishing' | 'legitimate' | null>(null);
  const [savingAttempt, setSavingAttempt] = useState(false);

  const [stats, setStats] = useState<SimulationStatsResponse | null>(null);
  const [aiChecking, setAiChecking] = useState(false);
  const [aiOpinion, setAiOpinion] = useState<ExplainableReport | null>(null);

  const filteredScenarios = SIMULATION_SCENARIOS.filter((s) =>
    difficultyFilter === 'All' ? true : s.difficulty === difficultyFilter
  );
  const activeScenario =
    filteredScenarios.find((s) => s.id === activeId) || filteredScenarios[0] || SIMULATION_SCENARIOS[0];

  async function loadStats() {
    try {
      const res = await apiRequest<SimulationStatsResponse>('/api/simulations/stats', { token });
      setStats(res);
    } catch {
      // ignore initial load fallback
    }
  }

  useEffect(() => {
    loadStats();
  }, [token]);

  function selectScenario(scenarioId: string) {
    setActiveId(scenarioId);
    setSelectedClues([]);
    setSubmittedVerdict(null);
    setAiOpinion(null);
    setHoveredUrl(null);
  }

  function toggleClue(clueId: string) {
    if (submittedVerdict) return;
    setSelectedClues((prev) =>
      prev.includes(clueId) ? prev.filter((id) => id !== clueId) : [...prev, clueId]
    );
  }

  async function submitDecision(verdict: 'phishing' | 'legitimate') {
    setSubmittedVerdict(verdict);
    const isCorrect =
      (verdict === 'phishing' && activeScenario.isPhishing) ||
      (verdict === 'legitimate' && !activeScenario.isPhishing);

    const expectedSet = new Set(activeScenario.expectedClueIds);
    const cluesSpotted = activeScenario.isPhishing
      ? selectedClues.filter((id) => expectedSet.has(id)).length
      : selectedClues.length === 0
        ? 1
        : 0;
    const cluesTotal = activeScenario.isPhishing ? activeScenario.expectedClueIds.length : 1;

    setSavingAttempt(true);
    try {
      await apiRequest('/api/simulations/attempt', {
        method: 'POST',
        token,
        body: {
          scenarioId: activeScenario.id,
          selectedVerdict: verdict,
          isCorrect,
          cluesSpotted,
          cluesTotal,
          difficulty: activeScenario.difficulty,
        },
      });
      await loadStats();
    } finally {
      setSavingAttempt(false);
    }
  }

  async function runAiSecondOpinion() {
    setAiChecking(true);
    try {
      const rawText = [
        `Subject: ${activeScenario.subject}`,
        `From: ${activeScenario.fromDisplay} <${activeScenario.fromEmail}>`,
        `Reply-To: ${activeScenario.replyToEmail}`,
        '',
        ...activeScenario.bodyParagraphs,
        activeScenario.ctaActualUrl ? `Link: ${activeScenario.ctaActualUrl}` : '',
      ]
        .filter(Boolean)
        .join('\n');

      const res = await apiRequest<{ explanation: ExplainableReport }>('/api/public/demo-scan', {
        method: 'POST',
        token,
        body: { mode: 'email', input: rawText },
      });
      setAiOpinion(res.explanation);
    } finally {
      setAiChecking(false);
    }
  }

  function goToNextScenario() {
    const idx = filteredScenarios.findIndex((s) => s.id === activeScenario.id);
    const next = filteredScenarios[(idx + 1) % filteredScenarios.length];
    if (next) selectScenario(next.id);
  }

  const latestByScenario = new Map(
    (stats?.attempts || []).map((a) => [a.scenarioId, a])
  );

  const isCorrectVerdict =
    submittedVerdict !== null &&
    ((submittedVerdict === 'phishing' && activeScenario.isPhishing) ||
      (submittedVerdict === 'legitimate' && !activeScenario.isPhishing));

  return (
    <div className="space-y-6">
      {/* Top Banner + Performance Stats */}
      <div className="glass-surface rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-violet-600/15 border border-violet-500/30 shrink-0">
              <Crosshair className="h-5 w-5 text-violet-600 dark:text-violet-400" aria-hidden="true" />
            </div>
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Interactive Spear-Phishing Simulation &amp; Training Lab
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Inspect email headers, hover links safely, tag forensic clues, and test your detection accuracy against real AI explanations.
              </p>
            </div>
          </div>

          <div className="inline-flex rounded-lg bg-slate-100 dark:bg-[#070B14] p-1 border border-slate-200 dark:border-slate-800">
            {(['All', 'Beginner', 'Intermediate', 'Advanced'] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => {
                  setDifficultyFilter(lvl);
                  const firstMatch = SIMULATION_SCENARIOS.find((s) =>
                    lvl === 'All' ? true : s.difficulty === lvl
                  );
                  if (firstMatch) selectScenario(firstMatch.id);
                }}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  difficultyFilter === lvl
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs pt-2 border-t border-slate-200 dark:border-slate-800/80">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
            <div className="text-slate-500 dark:text-slate-400">Scenarios Practiced</div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-white">
              {stats?.summary.scenariosCompleted ?? 0} / {SIMULATION_SCENARIOS.length}
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
            <div className="text-slate-500 dark:text-slate-400">Trainee Accuracy</div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
              {stats?.summary.accuracyRate ?? 0}%
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
            <div className="text-slate-500 dark:text-slate-400">Correct Verdicts</div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-blue-600 dark:text-cyan-400">
              {stats?.summary.correctCount ?? 0} / {stats?.summary.totalAttempts ?? 0}
            </div>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/60 p-3">
            <div className="text-slate-500 dark:text-slate-400">Clues Tagged</div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-violet-600 dark:text-violet-400">
              {stats?.summary.totalCluesSpotted ?? 0}
            </div>
          </div>
        </div>
      </div>

      {/* Main Inbox Simulation Split View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Simulated Inbox Queue */}
        <div className="lg:col-span-4 glass-surface rounded-xl p-4 space-y-2">
          <div className="px-2 py-1 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="font-semibold text-slate-800 dark:text-slate-200">Training Inbox Queue</span>
            <span className="font-mono tabular-nums">{filteredScenarios.length} drills</span>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800/70">
            {filteredScenarios.map((sc) => {
              const active = sc.id === activeScenario.id;
              const prevAttempt = latestByScenario.get(sc.id);
              return (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => selectScenario(sc.id)}
                  className={`w-full text-left px-3 py-3 transition-colors rounded-lg cursor-pointer ${
                    active
                      ? 'bg-blue-50 dark:bg-blue-600/15'
                      : 'hover:bg-slate-100/70 dark:hover:bg-slate-900/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-900 dark:text-white truncate">{sc.title}</span>
                    {prevAttempt && (
                      <span
                        className={`shrink-0 inline-flex items-center gap-1 font-mono ${
                          prevAttempt.isCorrect
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-rose-600 dark:text-rose-400'
                        }`}
                      >
                        {prevAttempt.isCorrect ? (
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                        ) : (
                          <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                        )}
                      </span>
                    )}
                  </div>
                  <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                    <span>{sc.difficulty}</span>
                    <span aria-hidden="true">·</span>
                    <span className="truncate">{sc.department}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right: Simulated Email Reader + Forensic Checklist + Debrief */}
        <div className="lg:col-span-8 space-y-5">
          <div className="glass-surface rounded-xl overflow-hidden">
            {/* Simulated Email Client Header */}
            <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex flex-wrap items-center justify-between gap-3 bg-slate-50/70 dark:bg-[#0A101E]">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <span>{activeScenario.difficulty}</span>
                  <span aria-hidden="true">·</span>
                  <span>{activeScenario.department}</span>
                  <span aria-hidden="true">·</span>
                  <span>{activeScenario.receivedAt}</span>
                </div>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                  {activeScenario.subject}
                </h3>
              </div>

              <button
                type="button"
                onClick={() => setShowRawHeaders((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-blue-500/60 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                {showRawHeaders ? 'Hide Raw Headers' : 'Inspect Headers'}
              </button>
            </div>

            {/* Email Metadata & Headers */}
            <div className="border-b border-slate-200 dark:border-slate-800 px-6 py-3.5 space-y-1.5 text-xs bg-white dark:bg-[#0D1424]">
              <div className="flex flex-wrap gap-x-2">
                <span className="text-slate-500 dark:text-slate-400 w-20 shrink-0">From:</span>
                <span className="font-medium text-slate-900 dark:text-slate-100">{activeScenario.fromDisplay}</span>
                <span className="font-mono text-slate-600 dark:text-cyan-400">&lt;{activeScenario.fromEmail}&gt;</span>
              </div>
              {showRawHeaders && (
                <>
                  <div className="flex flex-wrap gap-x-2">
                    <span className="text-slate-500 dark:text-slate-400 w-20 shrink-0">Reply-To:</span>
                    <span className="font-mono text-slate-700 dark:text-slate-300">{activeScenario.replyToEmail}</span>
                  </div>
                  <div className="flex flex-wrap gap-x-2">
                    <span className="text-slate-500 dark:text-slate-400 w-20 shrink-0">Auth Check:</span>
                    <span className="font-mono text-slate-600 dark:text-slate-400">{activeScenario.authSummary}</span>
                  </div>
                </>
              )}
            </div>

            {/* Simulated Email Body */}
            <div className="p-6 space-y-4 text-sm leading-relaxed text-slate-800 dark:text-slate-200 bg-white dark:bg-[#070B14]/40">
              {activeScenario.bodyParagraphs.map((para, idx) => (
                <p key={idx}>{para}</p>
              ))}

              {activeScenario.ctaText && activeScenario.ctaActualUrl && (
                <div className="pt-2 space-y-2">
                  <button
                    type="button"
                    onMouseEnter={() => setHoveredUrl(activeScenario.ctaActualUrl || null)}
                    onMouseLeave={() => setHoveredUrl(null)}
                    onClick={() => setHoveredUrl(activeScenario.ctaActualUrl || null)}
                    className="rounded-lg border border-blue-500/40 bg-blue-600/10 px-4 py-2.5 text-xs font-semibold text-blue-700 dark:text-cyan-300 hover:bg-blue-600/20 transition-colors cursor-pointer"
                  >
                    {activeScenario.ctaText}
                  </button>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    Safe Link Inspector (click or hover button above to preview URL without opening):{' '}
                    <span className="text-amber-700 dark:text-amber-300">
                      {hoveredUrl ? hoveredUrl : 'Hover or tap button to reveal destination URL'}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {/* Step 1: Tag Forensic Clues + Submit Verdict */}
            <div className="border-t border-slate-200 dark:border-slate-800 p-6 space-y-4">
              <div className="space-y-1">
                <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Step 1 — Check Any Red Flags You Spotted (Leave Unchecked if Legitimate)
                </h4>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Select all indicators present in the headers, tone, or destination link above.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {CLUE_OPTIONS.map((clue) => {
                  const checked = selectedClues.includes(clue.id);
                  const expected = activeScenario.expectedClueIds.includes(clue.id);
                  let cls =
                    'border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/70 text-slate-700 dark:text-slate-300';
                  if (submittedVerdict) {
                    if (expected && checked) {
                      cls = 'border-emerald-500/50 bg-emerald-50 dark:bg-emerald-500/10 text-emerald-800 dark:text-emerald-300';
                    } else if (expected && !checked) {
                      cls = 'border-amber-500/50 bg-amber-50 dark:bg-amber-500/10 text-amber-800 dark:text-amber-300';
                    } else if (!expected && checked) {
                      cls = 'border-rose-500/50 bg-rose-50 dark:bg-rose-500/10 text-rose-800 dark:text-rose-300';
                    }
                  } else if (checked) {
                    cls = 'border-blue-500 bg-blue-50 dark:bg-blue-600/15 text-blue-900 dark:text-white';
                  }

                  return (
                    <button
                      key={clue.id}
                      type="button"
                      disabled={submittedVerdict !== null}
                      onClick={() => toggleClue(clue.id)}
                      className={`text-left rounded-lg border px-3.5 py-2.5 text-xs transition-colors cursor-pointer ${cls}`}
                    >
                      <span className="font-mono mr-2">{checked ? '[✓]' : '[ ]'}</span>
                      {clue.label}
                    </button>
                  );
                })}
              </div>

              {submittedVerdict === null ? (
                <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Step 2 — Classify this simulated email:
                  </span>
                  <div className="flex flex-wrap items-center gap-3">
                    <button
                      type="button"
                      disabled={savingAttempt}
                      onClick={() => submitDecision('legitimate')}
                      className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-50 dark:bg-emerald-500/10 px-4 py-2.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-500/20 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <MailCheck className="h-4 w-4" aria-hidden="true" />
                      Mark as Legitimate
                    </button>
                    <button
                      type="button"
                      disabled={savingAttempt}
                      onClick={() => submitDecision('phishing')}
                      className="inline-flex items-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-rose-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                      Report as Spear-Phishing
                    </button>
                  </div>
                </div>
              ) : (
                /* Forensic Debrief Card */
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070B14]/80 p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5">
                      {isCorrectVerdict ? (
                        <Award className="h-5 w-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                      ) : (
                        <AlertTriangle className="h-5 w-5 text-rose-600 dark:text-rose-400" aria-hidden="true" />
                      )}
                      <div>
                        <div
                          className={`text-sm font-semibold ${
                            isCorrectVerdict
                              ? 'text-emerald-700 dark:text-emerald-300'
                              : 'text-rose-700 dark:text-rose-300'
                          }`}
                        >
                          {isCorrectVerdict
                            ? `Accurate Assessment — Confirmed ${activeScenario.isPhishing ? 'Spear-Phishing' : 'Legitimate Email'}`
                            : `Review Needed — This scenario is ${activeScenario.isPhishing ? 'Spear-Phishing' : 'Legitimate'}`}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400">
                          {activeScenario.isPhishing
                            ? `Red flags spotted: ${activeScenario.expectedClueIds.filter((id) => selectedClues.includes(id)).length} / ${activeScenario.expectedClueIds.length}`
                            : selectedClues.length === 0
                              ? 'Correctly identified zero malicious indicators.'
                              : 'Flagged benign headers as suspicious.'}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={runAiSecondOpinion}
                        disabled={aiChecking}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-blue-500/40 bg-blue-50 dark:bg-blue-600/15 px-3 py-1.5 text-xs font-medium text-blue-700 dark:text-cyan-300 hover:bg-blue-100 dark:hover:bg-blue-600/25 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <BrainCircuit className="h-3.5 w-3.5" aria-hidden="true" />
                        {aiChecking ? 'Running ML...' : 'Compare with PHISHNET AI'}
                      </button>
                      <button
                        type="button"
                        onClick={() => selectScenario(activeScenario.id)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                        Retry
                      </button>
                      <button
                        type="button"
                        onClick={goToNextScenario}
                        className="inline-flex items-center gap-1 rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        Next Drill
                        <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                    {activeScenario.debriefSummary}
                  </p>
                  <div className="flex items-start gap-2 text-xs text-cyan-800 dark:text-cyan-300">
                    <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                    <span>
                      <strong>Defense Playbook:</strong> {activeScenario.protectiveAction}
                    </span>
                  </div>

                  {aiOpinion && (
                    <div className="border-t border-slate-200 dark:border-slate-800 pt-3 space-y-2">
                      {(() => {
                        const vis = getClassificationVisuals(aiOpinion.classification);
                        return (
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span className="font-semibold text-slate-800 dark:text-slate-200">
                              PHISHNET AI Classifier Verdict:{' '}
                              <span className={vis.textClass}>{aiOpinion.classification}</span>
                            </span>
                            <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                              Risk {aiOpinion.riskScore}/100 · Confidence {aiOpinion.confidence}%
                            </span>
                          </div>
                        );
                      })()}
                      <p className="text-xs text-slate-600 dark:text-slate-400">{aiOpinion.summary}</p>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
