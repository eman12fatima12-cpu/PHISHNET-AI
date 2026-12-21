import {
  AlertPriorityQueue,
  AnalysisHistoryStack,
  AnalysisRequestQueue,
  DSA_COMPLEXITIES,
  ThreatIndicatorGraph,
  ThreatIndicatorHashMap,
  binarySearchHistoryByMinRisk,
} from '../../server/dsa/structures.ts';
import { PhishNetMLEngine } from '../../server/ml/engine.ts';
import type {
  AwarenessProgressItem,
  BatchEmailAnalyzeResponse,
  BulkUrlAnalyzeResponse,
  BulkUrlScanRow,
  DashboardOverview,
  DsaSnapshot,
  EmailAnalysisResult,
  HistoryRecord,
  MessageAnalysisResult,
  ScannerModuleType,
  SecurityReportRecord,
  SimulationAttemptRecord,
  SimulationStatsResponse,
  ThreatAnalyticsResponse,
  ThreatClassification,
  ThreatIndicatorEntry,
  UrlAnalysisResult,
  UserProfile,
  WebsiteAssessmentResult,
} from '../types/phishnet';
import { inferTargetDepartment } from './departmentClassifier';
import { parseEmailTextFields } from './emailHeaderParser';
import {
  clearSessionContinuity,
  getSessionContinuity,
  LEGACY_LOCALSTORAGE_KEY,
  loadRootStoreFromIdb,
  saveRootStoreToIdb,
} from './offlineDb';
import { parseAndValidateUrl } from './urlParser';

const STORAGE_KEY = LEGACY_LOCALSTORAGE_KEY;

interface StoredUserAccount {
  profile: UserProfile;
  passwordHash: string;
}

interface StoredWorkspaceData {
  nextId: number;
  history: HistoryRecord[];
  details: Record<number, unknown>;
  reports: SecurityReportRecord[];
  awareness: AwarenessProgressItem[];
  simulations: SimulationAttemptRecord[];
}

interface OfflineRootStore {
  users: StoredUserAccount[];
  workspaces: Record<number, StoredWorkspaceData>;
  indicators: ThreatIndicatorEntry[];
}

let cachedMlEngine: PhishNetMLEngine | null = null;
function getEngine(): PhishNetMLEngine {
  if (!cachedMlEngine) {
    cachedMlEngine = new PhishNetMLEngine();
  }
  return cachedMlEngine;
}

const offlineRequestQueue = new AnalysisRequestQueue();
const offlineThreatGraph = new ThreatIndicatorGraph();
let graphBootstrapped = false;

const INITIAL_INDICATORS: ThreatIndicatorEntry[] = [
  { id: 1, indicator: 'urgent_account_suspension', indicatorType: 'linguistic', severity: 'critical', weight: 0.92, category: 'Urgency Framing', occurrences: 18, lastSeen: new Date().toISOString() },
  { id: 2, indicator: 'verify_credentials_now', indicatorType: 'linguistic', severity: 'critical', weight: 0.89, category: 'Credential Harvest', occurrences: 24, lastSeen: new Date().toISOString() },
  { id: 3, indicator: 'ip_literal_hostname', indicatorType: 'structural', severity: 'high', weight: 0.86, category: 'URL Anomaly', occurrences: 9, lastSeen: new Date().toISOString() },
  { id: 4, indicator: 'typosquatted_brand_domain', indicatorType: 'domain', severity: 'critical', weight: 0.94, category: 'Brand Impersonation', occurrences: 14, lastSeen: new Date().toISOString() },
  { id: 5, indicator: 'punycode_homoglyph', indicatorType: 'domain', severity: 'high', weight: 0.88, category: 'Homoglyph Attack', occurrences: 6, lastSeen: new Date().toISOString() },
  { id: 6, indicator: 'suspicious_tld_cluster', indicatorType: 'domain', severity: 'medium', weight: 0.68, category: 'Domain Risk', occurrences: 21, lastSeen: new Date().toISOString() },
  { id: 7, indicator: 'unencrypted_http_login', indicatorType: 'transport', severity: 'high', weight: 0.81, category: 'Transport Security', occurrences: 15, lastSeen: new Date().toISOString() },
  { id: 8, indicator: 'gift_card_wire_request', indicatorType: 'behavioral', severity: 'critical', weight: 0.95, category: 'Payment Fraud', occurrences: 12, lastSeen: new Date().toISOString() },
  { id: 9, indicator: 'otp_code_solicitation', indicatorType: 'behavioral', severity: 'critical', weight: 0.91, category: 'Account Takeover', occurrences: 11, lastSeen: new Date().toISOString() },
  { id: 10, indicator: 'excessive_subdomain_depth', indicatorType: 'structural', severity: 'medium', weight: 0.64, category: 'URL Obfuscation', occurrences: 13, lastSeen: new Date().toISOString() },
  { id: 11, indicator: 'at_symbol_url_redirect', indicatorType: 'structural', severity: 'high', weight: 0.84, category: 'URL Obfuscation', occurrences: 5, lastSeen: new Date().toISOString() },
  { id: 12, indicator: 'lookalike_sender_mismatch', indicatorType: 'header', severity: 'high', weight: 0.87, category: 'Spoofing', occurrences: 16, lastSeen: new Date().toISOString() },
];

function ensureGraphInitialized(indicators: ThreatIndicatorEntry[]): void {
  if (graphBootstrapped) return;
  graphBootstrapped = true;
  for (const row of indicators) {
    offlineThreatGraph.addNode(row.indicator, row.indicator.replace(/_/g, ' '), row.category, row.weight);
  }
  const baseEdges: Array<[string, string]> = [
    ['urgent_account_suspension', 'verify_credentials_now'],
    ['verify_credentials_now', 'typosquatted_brand_domain'],
    ['typosquatted_brand_domain', 'suspicious_tld_cluster'],
    ['verify_credentials_now', 'unencrypted_http_login'],
    ['urgent_account_suspension', 'gift_card_wire_request'],
    ['urgent_account_suspension', 'otp_code_solicitation'],
    ['lookalike_sender_mismatch', 'verify_credentials_now'],
    ['ip_literal_hostname', 'unencrypted_http_login'],
    ['punycode_homoglyph', 'typosquatted_brand_domain'],
    ['excessive_subdomain_depth', 'typosquatted_brand_domain'],
    ['at_symbol_url_redirect', 'suspicious_tld_cluster'],
  ];
  for (const [a, b] of baseEdges) {
    offlineThreatGraph.addCoOccurrence(a, b);
  }
}

let hydratedStore: OfflineRootStore | null = null;
let hydrationPromise: Promise<OfflineRootStore> | null = null;

function loadStoreSyncFallback(): OfflineRootStore {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as OfflineRootStore;
      if (parsed && Array.isArray(parsed.users) && parsed.workspaces) {
        ensureGraphInitialized(parsed.indicators || INITIAL_INDICATORS);
        return parsed;
      }
    }
  } catch {
    // fallback to clean initial store
  }
  const initial: OfflineRootStore = {
    users: [],
    workspaces: {},
    indicators: [...INITIAL_INDICATORS],
  };
  ensureGraphInitialized(initial.indicators);
  return initial;
}

async function ensureStoreHydrated(): Promise<OfflineRootStore> {
  if (hydratedStore) return hydratedStore;
  if (!hydrationPromise) {
    hydrationPromise = (async () => {
      try {
        const fromIdb = await loadRootStoreFromIdb<OfflineRootStore>();
        if (fromIdb && Array.isArray(fromIdb.users) && fromIdb.workspaces) {
          ensureGraphInitialized(fromIdb.indicators || INITIAL_INDICATORS);
          hydratedStore = fromIdb;
          return fromIdb;
        }
      } catch {
        // fallback cleanly
      }
      const fallback = loadStoreSyncFallback();
      hydratedStore = fallback;
      void saveRootStoreToIdb(fallback);
      return fallback;
    })();
  }
  return hydrationPromise;
}

let pendingPersistTimer: ReturnType<typeof setTimeout> | null = null;
let persistDirty = false;
let flushListenersAttached = false;

function flushStorePersistNow(): void {
  if (pendingPersistTimer) {
    clearTimeout(pendingPersistTimer);
    pendingPersistTimer = null;
  }
  if (!persistDirty || !hydratedStore) return;
  persistDirty = false;
  void saveRootStoreToIdb(hydratedStore);
}

function attachPersistFlushListeners(): void {
  if (flushListenersAttached || typeof window === 'undefined') return;
  flushListenersAttached = true;
  window.addEventListener('pagehide', flushStorePersistNow);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      flushStorePersistNow();
    }
  });
}

function saveStore(store: OfflineRootStore): void {
  hydratedStore = store;
  persistDirty = true;
  attachPersistFlushListeners();
  if (pendingPersistTimer) return;
  pendingPersistTimer = setTimeout(() => {
    pendingPersistTimer = null;
    if (!persistDirty || !hydratedStore) return;
    persistDirty = false;
    void saveRootStoreToIdb(hydratedStore);
  }, 250);
}

async function hashSecret(secret: string, salt: string): Promise<string> {
  const input = `${salt}:${secret}`;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const bytes = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  let acc = 2166136261;
  for (let i = 0; i < input.length; i++) {
    acc ^= input.charCodeAt(i);
    acc = Math.imul(acc, 16777619);
  }
  return (acc >>> 0).toString(16);
}

function daysAgoIso(days: number): string {
  return new Date(Date.now() - days * 86_400_000).toISOString();
}

function createSeedWorkspace(): StoredWorkspaceData {
  const engine = getEngine();
  const ws: StoredWorkspaceData = {
    nextId: 1,
    history: [],
    details: {},
    reports: [],
    awareness: [],
    simulations: [],
  };

  const sampleEmails = [
    {
      subject: 'URGENT Account Suspension Notice',
      sender: 'security@paypa1-support-verify.xyz',
      body: 'Your account has been temporarily limited due to unusual sign-in activity. Verify your identity within 24 hours at http://192.168.44.12/paypal-login or permanent closure will occur.',
      department: 'Finance & Payroll',
      daysAgo: 20,
    },
    {
      subject: 'Confidential Wire Transfer Approval Needed ASAP',
      sender: 'director.exec@gmail-private-desk.com',
      body: 'Are you at your desk? I am in a board meeting and need an urgent vendor wire transfer of $4,850 processed today or purchase gift cards immediately.',
      department: 'Executive Office',
      daysAgo: 17,
    },
    {
      subject: 'University MFA Token Reset Required Today',
      sender: 'helpdesk@campus-sso-verify.tk',
      body: 'IT Security detected an expired SSO certificate on your staff mailbox. Confirm your password and OTP code at http://campus-sso-verify.tk/mfa-reset.',
      department: 'IT & Helpdesk',
      daysAgo: 14,
    },
    {
      subject: 'HR Benefits Enrollment Verification Reminder',
      sender: 'benefits@hr-portal-update.xyz',
      body: 'Confirm your employee banking routing details within 12 hours to prevent payroll delay for the upcoming cycle.',
      department: 'Human Resources',
      daysAgo: 11,
    },
    {
      subject: 'Scholarship Disbursement Bank Update Required',
      sender: 'aid@student-grant-portal.top',
      body: 'Students must verify their tuition refund account immediately to unlock pending grant disbursement.',
      department: 'Admissions & Student Aid',
      daysAgo: 8,
    },
    {
      subject: 'CS402 Information Security Lecture Slides Posted',
      sender: 'prof.morgan@university.edu',
      body: 'Hello class, I uploaded Week 6 slides on cryptographic hash functions and TLS handshakes to the official course portal. Office hours remain Thursday at 2 PM.',
      department: 'Academic Faculty',
      daysAgo: 5,
    },
    {
      subject: 'Shared Encrypted Document Via DocuSign',
      sender: 'billing@docusign-view-files.xyz',
      body: 'You have received a confidential salary adjustment document. Sign in with your corporate email password to unlock the attachment immediately.',
      department: 'Finance & Payroll',
      daysAgo: 2,
    },
    {
      subject: 'Quarterly Procurement Policy Update',
      sender: 'procurement@university.edu',
      body: 'Please review the updated vendor onboarding checklist on the official intranet portal before submitting purchase orders next week.',
      department: 'Operations & Logistics',
      daysAgo: 1,
    },
  ];

  for (const item of sampleEmails) {
    const ml = engine.analyzeEmail(item.subject, item.sender, item.body);
    const id = ws.nextId++;
    const createdAt = daysAgoIso(item.daysAgo);
    const detail: EmailAnalysisResult = {
      id,
      subject: item.subject,
      sender: item.sender,
      bodyPreview: item.body.slice(0, 300),
      bodyFull: item.body,
      extractedLinks: ml.extractedLinks,
      extractedLinkRisks: ml.extractedLinkRisks,
      urgencySignals: ml.urgencySignals,
      impersonationSignals: ml.impersonationSignals,
      tfidfTokens: ml.tfidfTokens,
      headerChecks: ml.headerChecks,
      emailStats: ml.emailStats,
      explanation: ml.explanation,
      createdAt,
    };
    ws.details[id] = detail;
    ws.history.push({
      id,
      moduleType: 'email',
      referenceId: id,
      targetSummary: `${item.subject} (${item.sender})`,
      department: item.department,
      classification: ml.explanation.classification,
      riskScore: ml.explanation.riskScore,
      confidence: ml.explanation.confidence,
      topFeatures: ml.explanation.topFeatures,
      createdAt,
    });
  }

  const sampleUrls = [
    { url: 'https://login.microsoftonline.auth-verify-portal.tk/oauth2/token', department: 'IT & Helpdesk', daysAgo: 16 },
    { url: 'http://185.220.101.4/wp-admin/bank-of-america/login.htm', department: 'Finance & Payroll', daysAgo: 10 },
    { url: 'https://student-tuition-refund.xyz/claim?session=9021', department: 'Admissions & Student Aid', daysAgo: 6 },
    { url: 'https://owasp.org/www-project-top-ten/', department: 'Academic Faculty', daysAgo: 4 },
    { url: 'https://sso-vpn-gateway-support.top/auth', department: 'IT & Helpdesk', daysAgo: 1 },
  ];

  for (const item of sampleUrls) {
    const ml = engine.analyzeUrl(item.url);
    const id = ws.nextId++;
    const createdAt = daysAgoIso(item.daysAgo);
    const detail: UrlAnalysisResult = {
      id,
      url: item.url,
      protocol: ml.meta.protocol,
      domain: ml.meta.domain,
      subdomain: ml.meta.subdomain,
      path: ml.meta.path,
      hasIpAddress: ml.meta.hasIpAddress,
      urlLength: ml.meta.urlLength,
      subdomainCount: ml.meta.subdomainCount,
      suspiciousCharsCount: ml.meta.suspiciousCharsCount,
      entropy: ml.meta.entropy,
      keywordsDetected: ml.meta.keywordsDetected,
      explanation: ml.explanation,
      createdAt,
    };
    ws.details[id] = detail;
    ws.history.push({
      id,
      moduleType: 'url',
      referenceId: id,
      targetSummary: item.url,
      department: item.department,
      classification: ml.explanation.classification,
      riskScore: ml.explanation.riskScore,
      confidence: ml.explanation.confidence,
      topFeatures: ml.explanation.topFeatures,
      createdAt,
    });
  }

  const sampleMessages = [
    {
      channel: 'SMS',
      message: 'USPS Alert: Your parcel cannot be delivered due to invalid street number. Pay $1.99 redelivery fee: http://usps-track-fee.xyz',
      department: 'Operations & Logistics',
      daysAgo: 12,
    },
    {
      channel: 'WhatsApp',
      message: 'Urgent from CEO office: verify corporate gift card purchase for client summit within 1 hour.',
      department: 'Executive Office',
      daysAgo: 7,
    },
    {
      channel: 'Messaging App',
      message: 'Hey team, I pushed the updated API documentation to the repo. Let me know during standup if anything looks unclear.',
      department: 'IT & Helpdesk',
      daysAgo: 3,
    },
    {
      channel: 'SMS',
      message: 'HR Payroll Alert: Your direct deposit was paused. Re-enter credentials at http://payroll-hr-check.xyz today.',
      department: 'Human Resources',
      daysAgo: 0,
    },
  ];

  for (const item of sampleMessages) {
    const ml = engine.analyzeMessage(item.channel, item.message);
    const id = ws.nextId++;
    const createdAt = daysAgoIso(item.daysAgo);
    const detail: MessageAnalysisResult = {
      id,
      channel: item.channel,
      messagePreview: item.message.slice(0, 300),
      impersonationFlags: ml.impersonationFlags,
      paymentFlags: ml.paymentFlags,
      urgencyFlags: ml.urgencyFlags,
      offerFlags: ml.offerFlags,
      explanation: ml.explanation,
      createdAt,
    };
    ws.details[id] = detail;
    ws.history.push({
      id,
      moduleType: 'message',
      referenceId: id,
      targetSummary: `[${item.channel}] ${item.message.slice(0, 72)}...`,
      department: item.department,
      classification: ml.explanation.classification,
      riskScore: ml.explanation.riskScore,
      confidence: ml.explanation.confidence,
      topFeatures: ml.explanation.topFeatures,
      createdAt,
    });
  }

  ws.history.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  return ws;
}

function getOrSeedWorkspace(store: OfflineRootStore, userId: number, skipSeed = false): StoredWorkspaceData {
  if (!store.workspaces[userId]) {
    store.workspaces[userId] = skipSeed
      ? {
          nextId: 1,
          history: [],
          details: {},
          reports: [],
          awareness: [],
          simulations: [],
        }
      : createSeedWorkspace();
    saveStore(store);
  }
  return store.workspaces[userId];
}

function ensureMirrorUser(store: OfflineRootStore, profile: UserProfile): { userId: number; ws: StoredWorkspaceData } {
  const email = profile.email.trim().toLowerCase();
  let existing = store.users.find((u) => u.profile.email === email);
  if (!existing) {
    const nextId = store.users.reduce((m, u) => Math.max(m, u.profile.id), 0) + 1;
    existing = {
      profile: {
        ...profile,
        id: nextId,
        email,
      },
      passwordHash: '',
    };
    store.users.push(existing);
  } else {
    existing.profile = {
      ...existing.profile,
      fullName: profile.fullName,
      role: profile.role,
      organization: profile.organization,
    };
  }
  const ws = getOrSeedWorkspace(store, existing.profile.id, true);
  return { userId: existing.profile.id, ws };
}

export async function mirrorUserToOfflineStore(profile: UserProfile): Promise<void> {
  const store = await ensureStoreHydrated();
  ensureMirrorUser(store, profile);
  saveStore(store);
}

export async function mirrorWorkspaceSliceToOfflineStore(
  userEmail: string,
  slice: {
    history?: HistoryRecord[];
    detail?: { id: number; data: unknown; historyRecord?: HistoryRecord };
    reports?: SecurityReportRecord[];
    awareness?: AwarenessProgressItem[];
    simulations?: SimulationAttemptRecord[];
  }
): Promise<void> {
  const normalized = userEmail.trim().toLowerCase();
  if (!normalized) return;
  const store = await ensureStoreHydrated();
  let userAcc = store.users.find((u) => u.profile.email === normalized);
  if (!userAcc) {
    const nextId = store.users.reduce((m, u) => Math.max(m, u.profile.id), 0) + 1;
    userAcc = {
      profile: {
        id: nextId,
        email: normalized,
        fullName: 'Security Analyst',
        role: 'Security Analyst',
        organization: 'PHISHNET Workspace',
        createdAt: new Date().toISOString(),
      },
      passwordHash: '',
    };
    store.users.push(userAcc);
  }

  const ws = getOrSeedWorkspace(store, userAcc.profile.id, true);

  if (Array.isArray(slice.history)) {
    const existingById = new Map(ws.history.map((item) => [item.id, item]));
    for (const rec of slice.history) {
      existingById.set(rec.id, rec);
      if (rec.id >= ws.nextId) ws.nextId = rec.id + 1;
    }
    ws.history = Array.from(existingById.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );
  }

  if (slice.detail) {
    ws.details[slice.detail.id] = slice.detail.data;
    if (slice.detail.id >= ws.nextId) ws.nextId = slice.detail.id + 1;
    if (slice.detail.historyRecord && !ws.history.some((h) => h.id === slice.detail!.historyRecord!.id)) {
      ws.history.unshift(slice.detail.historyRecord);
    }
  }

  if (Array.isArray(slice.reports)) {
    const reportMap = new Map(ws.reports.map((r) => [r.id, r]));
    for (const r of slice.reports) {
      reportMap.set(r.id, r);
    }
    ws.reports = Array.from(reportMap.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );
  }

  if (Array.isArray(slice.awareness)) {
    const awarenessMap = new Map(ws.awareness.map((a) => [a.lessonId, a]));
    for (const a of slice.awareness) {
      awarenessMap.set(a.lessonId, a);
    }
    ws.awareness = Array.from(awarenessMap.values());
  }

  if (Array.isArray(slice.simulations)) {
    const simMap = new Map(ws.simulations.map((s) => [s.id, s]));
    for (const s of slice.simulations) {
      simMap.set(s.id, s);
    }
    ws.simulations = Array.from(simMap.values()).sort((a, b) =>
      b.createdAt.localeCompare(a.createdAt)
    );
  }

  saveStore(store);
}

function resolveUserIdFromToken(store: OfflineRootStore, token?: string | null, continuityEmail?: string | null): number {
  if (token && token.startsWith('offline:')) {
    const email = token.slice('offline:'.length).trim().toLowerCase();
    const found = store.users.find((u) => u.profile.email === email);
    if (found) return found.profile.id;
  }
  if (continuityEmail) {
    const normalized = continuityEmail.trim().toLowerCase();
    const found = store.users.find((u) => u.profile.email === normalized);
    if (found) return found.profile.id;
  }
  if (store.users.length > 0) {
    return store.users[0].profile.id;
  }
  // Auto-provision local offline analyst profile if user opened offline without prior registration
  const profile: UserProfile = {
    id: 1,
    email: 'analyst@offline.local',
    fullName: 'Offline Security Analyst',
    role: 'Security Analyst',
    organization: 'Local Device Workspace',
    createdAt: new Date().toISOString(),
  };
  store.users.push({ profile, passwordHash: '' });
  getOrSeedWorkspace(store, profile.id);
  saveStore(store);
  return profile.id;
}

function updateOfflineIndicators(store: OfflineRootStore, indicators: string[]): void {
  for (let i = 0; i < indicators.length; i++) {
    const ind = indicators[i];
    const found = store.indicators.find((x) => x.indicator === ind);
    if (found) {
      found.occurrences++;
      found.lastSeen = new Date().toISOString();
    } else {
      store.indicators.push({
        id: store.indicators.length + 1,
        indicator: ind,
        indicatorType: 'ml_signal',
        severity: 'high',
        weight: 0.85,
        category: 'Detected Pattern',
        occurrences: 1,
        lastSeen: new Date().toISOString(),
      });
    }
    for (let j = i + 1; j < indicators.length; j++) {
      offlineThreatGraph.addCoOccurrence(ind, indicators[j]);
    }
  }
}

function executeEmailOffline(
  store: OfflineRootStore,
  ws: StoredWorkspaceData,
  rawContent: string,
  explicitSubject?: string,
  explicitSender?: string,
  explicitReplyTo?: string
): EmailAnalysisResult {
  const start = performance.now();
  const engine = getEngine();
  const sanitized = rawContent.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  const parsed = parseEmailTextFields(sanitized, explicitSubject, explicitSender, explicitReplyTo);
  const ml = engine.analyzeEmail(parsed.subject, parsed.sender, parsed.body, parsed.replyTo);
  updateOfflineIndicators(store, ml.explanation.indicatorsTriggered);

  const id = ws.nextId++;
  const createdAt = new Date().toISOString();
  const department = inferTargetDepartment(`${parsed.subject} ${parsed.sender} ${parsed.body}`);

  const result: EmailAnalysisResult = {
    id,
    subject: parsed.subject,
    sender: parsed.sender,
    bodyPreview: parsed.body.slice(0, 300),
    bodyFull: parsed.body.slice(0, 4000),
    extractedLinks: ml.extractedLinks,
    extractedLinkRisks: ml.extractedLinkRisks,
    urgencySignals: ml.urgencySignals,
    impersonationSignals: ml.impersonationSignals,
    tfidfTokens: ml.tfidfTokens,
    headerChecks: ml.headerChecks,
    emailStats: ml.emailStats,
    explanation: ml.explanation,
    createdAt,
  };

  ws.details[id] = result;
  ws.history.unshift({
    id,
    moduleType: 'email',
    referenceId: id,
    targetSummary: `${parsed.subject.slice(0, 64)} (${parsed.sender.slice(0, 40)})`,
    department,
    classification: ml.explanation.classification,
    riskScore: ml.explanation.riskScore,
    confidence: ml.explanation.confidence,
    topFeatures: ml.explanation.topFeatures,
    createdAt,
  });

  offlineRequestQueue.enqueue({
    jobId: `EM-${id}`,
    moduleType: 'email',
    status: 'completed',
    durationMs: Number((performance.now() - start).toFixed(2)),
    timestamp: createdAt,
  });

  return result;
}

export async function handleOfflineApiRequest<T>(
  rawPath: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    token?: string | null;
    body?: unknown;
  } = {}
): Promise<T> {
  const urlObj = new URL(rawPath, 'https://phishnet.local');
  const pathname = urlObj.pathname;
  const method = (options.method || 'GET').toUpperCase();
  const body = (options.body || {}) as Record<string, unknown>;
  const store = await ensureStoreHydrated();
  const engine = getEngine();

  if (pathname === '/api/health') {
    return { status: 'ok', hasUsers: store.users.length > 0 } as T;
  }

  if (pathname === '/api/public/model-benchmarks') {
    return {
      models: engine.evaluationMetrics,
      complexities: DSA_COMPLEXITIES,
    } as T;
  }

  if (pathname === '/api/public/demo-scan' && method === 'POST') {
    const mode = String(body.mode || 'email');
    const input = String(body.input || '');
    if (!input || input.trim().length < 4 || input.length > 4000) {
      throw new Error('Provide a sample string between 4 and 4000 characters.');
    }
    if (mode === 'url') {
      const parsed = parseAndValidateUrl(input);
      if (!parsed.valid) throw new Error(parsed.error || 'Invalid URL.');
      const res = engine.analyzeUrl(parsed.normalizedUrl);
      return { mode: 'url', explanation: res.explanation } as T;
    }
    const parsedEmail = parseEmailTextFields(input);
    const res = engine.analyzeEmail(parsedEmail.subject, parsedEmail.sender, parsedEmail.body);
    return { mode: 'email', explanation: res.explanation } as T;
  }

  if (pathname === '/api/auth/register' && method === 'POST') {
    const email = String(body.email || '').trim().toLowerCase();
    const fullName = String(body.fullName || '').trim();
    const organization = String(body.organization || 'University InfoSec Lab').trim();
    const password = String(body.password || '');

    if (!email || !fullName || !password) {
      throw new Error('Full name, email, and password are required.');
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new Error('Please enter a valid email address.');
    }
    if (password.length < 8) {
      throw new Error('Password must be at least 8 characters long.');
    }
    if (store.users.some((u) => u.profile.email === email)) {
      throw new Error('An account with this email already exists on this device.');
    }

    const nextId = store.users.reduce((m, u) => Math.max(m, u.profile.id), 0) + 1;
    const profile: UserProfile = {
      id: nextId,
      email,
      fullName: fullName.slice(0, 80),
      role: 'Security Analyst',
      organization: organization.slice(0, 100) || 'University InfoSec Lab',
      createdAt: new Date().toISOString(),
    };
    const passwordHash = await hashSecret(password, email);
    store.users.push({ profile, passwordHash });
    getOrSeedWorkspace(store, profile.id);
    saveStore(store);

    return {
      token: `offline:${email}`,
      user: profile,
    } as T;
  }

  if (pathname === '/api/auth/login' && method === 'POST') {
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!email || !password) {
      throw new Error('Email and password are required.');
    }
    const existing = store.users.find((u) => u.profile.email === email);
    if (!existing) {
      throw new Error('No offline workspace found for this email yet. Create an account to initialize one.');
    }
    const passwordHash = await hashSecret(password, email);
    if (existing.passwordHash && existing.passwordHash !== passwordHash) {
      throw new Error('Invalid email or password.');
    }
    return {
      token: `offline:${email}`,
      user: existing.profile,
    } as T;
  }

  if (pathname === '/api/auth/offline-quick' && method === 'POST') {
    const existing = store.users.find((u) => u.profile.email === 'analyst@offline.local');
    if (existing) {
      getOrSeedWorkspace(store, existing.profile.id);
      return {
        token: `offline:${existing.profile.email}`,
        user: existing.profile,
      } as T;
    }
    const nextId = store.users.reduce((m, u) => Math.max(m, u.profile.id), 0) + 1;
    const profile: UserProfile = {
      id: nextId,
      email: 'analyst@offline.local',
      fullName: 'Security Analyst (Offline Device)',
      role: 'InfoSec Analyst',
      organization: 'On-Device PhishNet Workspace',
      createdAt: new Date().toISOString(),
    };
    store.users.push({ profile, passwordHash: '' });
    getOrSeedWorkspace(store, profile.id);
    saveStore(store);
    return {
      token: `offline:${profile.email}`,
      user: profile,
    } as T;
  }

  if (pathname === '/api/auth/session' && method === 'GET') {
    const continuity = await getSessionContinuity();
    if (!continuity || !continuity.user) {
      return { authenticated: false, token: null, user: null } as T;
    }
    ensureMirrorUser(store, continuity.user);
    saveStore(store);
    return {
      authenticated: true,
      token: `offline:${continuity.user.email}`,
      user: continuity.user,
    } as T;
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    await clearSessionContinuity();
    return { loggedOut: true } as T;
  }

  const continuity = await getSessionContinuity();
  const userId = resolveUserIdFromToken(store, options.token, continuity?.email);
  const ws = getOrSeedWorkspace(store, userId);

  if (pathname === '/api/auth/me' && method === 'GET') {
    const userAcc = store.users.find((u) => u.profile.id === userId);
    if (!userAcc) throw new Error('Account not found.');
    return { user: userAcc.profile } as T;
  }

  if (pathname === '/api/auth/profile' && method === 'PATCH') {
    const userAcc = store.users.find((u) => u.profile.id === userId);
    if (!userAcc) throw new Error('Account not found.');
    const fullName = String(body.fullName || '').trim();
    if (!fullName) throw new Error('Full name is required.');
    userAcc.profile = {
      ...userAcc.profile,
      fullName: fullName.slice(0, 80),
      organization: String(body.organization || userAcc.profile.organization).trim().slice(0, 100),
      role: String(body.role || userAcc.profile.role).trim().slice(0, 60),
    };
    saveStore(store);
    return { user: userAcc.profile } as T;
  }

  if (pathname === '/api/dashboard/overview') {
    const records = ws.history.slice(0, 250);
    let phishingDetected = 0;
    let suspiciousDetected = 0;
    let safeAnalyzed = 0;
    let riskSum = 0;
    const moduleBuckets: Record<ScannerModuleType, { phishing: number; suspicious: number; safe: number }> = {
      email: { phishing: 0, suspicious: 0, safe: 0 },
      url: { phishing: 0, suspicious: 0, safe: 0 },
      website: { phishing: 0, suspicious: 0, safe: 0 },
      message: { phishing: 0, suspicious: 0, safe: 0 },
    };
    const timelineMap = new Map<string, { phishing: number; suspicious: number; safe: number }>();
    const pq = new AlertPriorityQueue();

    for (const r of records) {
      riskSum += r.riskScore;
      const dateKey = r.createdAt.slice(0, 10);
      if (!timelineMap.has(dateKey)) timelineMap.set(dateKey, { phishing: 0, suspicious: 0, safe: 0 });
      const dbkt = timelineMap.get(dateKey)!;
      const mbkt = moduleBuckets[r.moduleType];

      if (r.classification === 'Likely Phishing') {
        phishingDetected++;
        dbkt.phishing++;
        mbkt.phishing++;
      } else if (r.classification === 'Suspicious') {
        suspiciousDetected++;
        dbkt.suspicious++;
        mbkt.suspicious++;
      } else {
        safeAnalyzed++;
        dbkt.safe++;
        mbkt.safe++;
      }

      if (r.riskScore >= 35) {
        pq.push({
          id: r.id,
          moduleType: r.moduleType,
          targetSummary: r.targetSummary,
          riskScore: r.riskScore,
          classification: r.classification,
          createdAt: r.createdAt,
        });
      }
    }

    const overview: DashboardOverview = {
      totals: {
        totalScans: records.length,
        phishingDetected,
        suspiciousDetected,
        safeAnalyzed,
        avgRiskScore: records.length > 0 ? Number((riskSum / records.length).toFixed(1)) : 0,
      },
      byModule: [
        { module: 'Email', ...moduleBuckets.email },
        { module: 'URL', ...moduleBuckets.url },
        { module: 'Website', ...moduleBuckets.website },
        { module: 'Message', ...moduleBuckets.message },
      ],
      timeline: Array.from(timelineMap.entries())
        .sort((a, b) => a[0].localeCompare(b[0]))
        .slice(-10)
        .map(([date, counts]) => ({ date, ...counts })),
      recentHistory: records.slice(0, 7),
      priorityAlerts: pq.topK(5),
      insights: [
        phishingDetected > 0
          ? `${phishingDetected} high-risk phishing artifact(s) detected locally, prioritized via binary max-heap alert triage.`
          : 'No high-risk phishing alerts triggered yet in your local workspace.',
        'Offline ML inference engine active: TF-IDF NLP, Logistic Regression, and Random Forest execute directly on your device.',
        `All 4 trained classifiers run zero-leakage splits (Email NLP F1: ${engine.evaluationMetrics[0]?.f1Score ?? 0}%).`,
      ],
    };
    return overview as T;
  }

  if (pathname === '/api/dashboard/analytics') {
    const rawDays = (urlObj.searchParams.get('days') || '30').toLowerCase();
    const rawModule = (urlObj.searchParams.get('module') || 'all').toLowerCase();
    const windowDays: number | 'all' =
      rawDays === 'all' ? 'all' : [7, 14, 30, 90].includes(Number(rawDays)) ? Number(rawDays) : 30;
    const moduleFilter: 'all' | ScannerModuleType = ['email', 'url', 'website', 'message'].includes(rawModule)
      ? (rawModule as ScannerModuleType)
      : 'all';

    const cutoffDate =
      windowDays === 'all' ? null : new Date(Date.now() - windowDays * 86_400_000).toISOString().slice(0, 10);
    const filtered = ws.history.filter((r) => {
      const recDate = r.createdAt.slice(0, 10);
      if (cutoffDate && recDate < cutoffDate) return false;
      if (moduleFilter !== 'all' && r.moduleType !== moduleFilter) return false;
      return true;
    });

    let phishingCount = 0;
    let suspiciousCount = 0;
    let safeCount = 0;
    let riskSum = 0;
    const trendMap = new Map<string, { phishing: number; suspicious: number; safe: number; riskSum: number; total: number }>();
    const deptMap = new Map<string, { phishing: number; suspicious: number; safe: number; riskSum: number; total: number }>();
    const vectorMap: Record<ScannerModuleType, { label: string; phishing: number; suspicious: number; safe: number; total: number }> = {
      email: { label: 'Email', phishing: 0, suspicious: 0, safe: 0, total: 0 },
      url: { label: 'URL', phishing: 0, suspicious: 0, safe: 0, total: 0 },
      website: { label: 'Website', phishing: 0, suspicious: 0, safe: 0, total: 0 },
      message: { label: 'Message', phishing: 0, suspicious: 0, safe: 0, total: 0 },
    };

    for (const r of filtered) {
      riskSum += r.riskScore;
      const dateKey = r.createdAt.slice(0, 10);
      const deptKey = r.department || 'General Campus';
      if (!trendMap.has(dateKey)) trendMap.set(dateKey, { phishing: 0, suspicious: 0, safe: 0, riskSum: 0, total: 0 });
      if (!deptMap.has(deptKey)) deptMap.set(deptKey, { phishing: 0, suspicious: 0, safe: 0, riskSum: 0, total: 0 });
      const t = trendMap.get(dateKey)!;
      const d = deptMap.get(deptKey)!;
      const v = vectorMap[r.moduleType];
      t.total++;
      t.riskSum += r.riskScore;
      d.total++;
      d.riskSum += r.riskScore;
      v.total++;

      if (r.classification === 'Likely Phishing') {
        phishingCount++;
        t.phishing++;
        d.phishing++;
        v.phishing++;
      } else if (r.classification === 'Suspicious') {
        suspiciousCount++;
        t.suspicious++;
        d.suspicious++;
        v.suspicious++;
      } else {
        safeCount++;
        t.safe++;
        d.safe++;
        v.safe++;
      }
    }

    const totalScans = filtered.length;
    const pct = (part: number, whole: number) => (whole > 0 ? Number(((part / whole) * 100).toFixed(1)) : 0);

    const departmentStats = Array.from(deptMap.entries())
      .map(([department, b]) => ({
        department,
        total: b.total,
        phishing: b.phishing,
        suspicious: b.suspicious,
        safe: b.safe,
        attackRate: pct(b.phishing + b.suspicious, b.total),
        avgRiskScore: Number((b.riskSum / b.total).toFixed(1)),
      }))
      .sort((a, b) => b.phishing * 2 + b.suspicious - (a.phishing * 2 + a.suspicious) || b.avgRiskScore - a.avgRiskScore);

    const payload: ThreatAnalyticsResponse = {
      windowDays,
      moduleFilter,
      summary: {
        totalScans,
        phishingCount,
        suspiciousCount,
        safeCount,
        phishingRate: pct(phishingCount, totalScans),
        suspiciousRate: pct(suspiciousCount, totalScans),
        safeRate: pct(safeCount, totalScans),
        avgRiskScore: totalScans > 0 ? Number((riskSum / totalScans).toFixed(1)) : 0,
        topAttackedDepartment:
          departmentStats.find((d) => d.phishing > 0 || d.suspicious > 0)?.department ||
          departmentStats[0]?.department ||
          'None Yet',
      },
      trends: Array.from(trendMap.entries())
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([date, b]) => ({
          date,
          phishing: b.phishing,
          suspicious: b.suspicious,
          safe: b.safe,
          total: b.total,
          avgRiskScore: Number((b.riskSum / b.total).toFixed(1)),
          phishingRate: pct(b.phishing + b.suspicious, b.total),
        })),
      classificationRates: [
        { classification: 'Likely Phishing', count: phishingCount, rate: pct(phishingCount, totalScans), color: '#F43F5E' },
        { classification: 'Suspicious', count: suspiciousCount, rate: pct(suspiciousCount, totalScans), color: '#F59E0B' },
        { classification: 'Likely Safe', count: safeCount, rate: pct(safeCount, totalScans), color: '#10B981' },
      ],
      vectorRates: (Object.keys(vectorMap) as ScannerModuleType[]).map((modKey) => {
        const b = vectorMap[modKey];
        return {
          module: b.label,
          moduleType: modKey,
          total: b.total,
          phishing: b.phishing,
          suspicious: b.suspicious,
          safe: b.safe,
          phishingRate: pct(b.phishing, b.total),
          suspiciousRate: pct(b.suspicious, b.total),
          safeRate: pct(b.safe, b.total),
        };
      }),
      departmentStats,
    };

    return payload as T;
  }

  if (pathname === '/api/analyze/email' && method === 'POST') {
    const content = String(body.content || '');
    if (content.trim().length < 10) {
      throw new Error('Please paste email content or upload a valid .txt email file (minimum 10 characters).');
    }
    const result = executeEmailOffline(
      store,
      ws,
      content,
      body.subject ? String(body.subject) : undefined,
      body.sender ? String(body.sender) : undefined,
      body.replyTo ? String(body.replyTo) : undefined
    );
    saveStore(store);
    return result as T;
  }

  if (pathname === '/api/analyze/email/batch' && method === 'POST') {
    const items = Array.isArray(body.items) ? (body.items as Array<Record<string, unknown>>) : [];
    if (items.length === 0) throw new Error('Provide at least one email sample in the batch queue.');
    const results: Array<{ index: number; result: EmailAnalysisResult }> = [];
    const errors: Array<{ index: number; error: string }> = [];
    items.slice(0, 20).forEach((item, index) => {
      const rawContent = typeof item?.content === 'string' ? item.content : '';
      const subjStr = typeof item?.subject === 'string' ? item.subject : '';
      if (rawContent.trim().length < 6 && subjStr.trim().length < 6) {
        errors.push({ index, error: 'Email body or subject is too short (minimum 6 characters).' });
        return;
      }
      const effectiveContent = rawContent.trim().length >= 6 ? rawContent : subjStr;
      const result = executeEmailOffline(
        store,
        ws,
        effectiveContent,
        subjStr || undefined,
        typeof item?.sender === 'string' ? item.sender : undefined,
        typeof item?.replyTo === 'string' ? item.replyTo : undefined
      );
      results.push({ index, result });
    });
    saveStore(store);
    return { results, errors } as BatchEmailAnalyzeResponse as T;
  }

  if (pathname === '/api/analyze/url' && method === 'POST') {
    const start = performance.now();
    const urlStr = String(body.url || '');
    const parsed = parseAndValidateUrl(urlStr);
    if (!parsed.valid) throw new Error(parsed.error || 'Invalid URL.');
    const ml = engine.analyzeUrl(parsed.normalizedUrl);
    updateOfflineIndicators(store, ml.explanation.indicatorsTriggered);

    const id = ws.nextId++;
    const createdAt = new Date().toISOString();
    const result: UrlAnalysisResult = {
      id,
      url: parsed.normalizedUrl,
      protocol: ml.meta.protocol,
      domain: ml.meta.domain,
      subdomain: ml.meta.subdomain,
      path: ml.meta.path,
      hasIpAddress: ml.meta.hasIpAddress,
      urlLength: ml.meta.urlLength,
      subdomainCount: ml.meta.subdomainCount,
      suspiciousCharsCount: ml.meta.suspiciousCharsCount,
      entropy: ml.meta.entropy,
      keywordsDetected: ml.meta.keywordsDetected,
      explanation: ml.explanation,
      createdAt,
    };
    ws.details[id] = result;
    ws.history.unshift({
      id,
      moduleType: 'url',
      referenceId: id,
      targetSummary: parsed.normalizedUrl.slice(0, 140),
      department: inferTargetDepartment(parsed.normalizedUrl),
      classification: ml.explanation.classification,
      riskScore: ml.explanation.riskScore,
      confidence: ml.explanation.confidence,
      topFeatures: ml.explanation.topFeatures,
      createdAt,
    });
    offlineRequestQueue.enqueue({
      jobId: `UR-${id}`,
      moduleType: 'url',
      status: 'completed',
      durationMs: Number((performance.now() - start).toFixed(2)),
      timestamp: createdAt,
    });
    saveStore(store);
    return result as T;
  }

  if (pathname === '/api/analyze/url/batch' && method === 'POST') {
    const start = performance.now();
    const rawUrls = Array.isArray(body.urls) ? (body.urls as unknown[]) : [];
    const normalizedInputs = rawUrls
      .filter((u): u is string => typeof u === 'string')
      .map((u) => u.trim())
      .filter(Boolean)
      .slice(0, 50);

    if (normalizedInputs.length === 0) {
      throw new Error('Provide between 1 and 50 URLs or domains to scan.');
    }

    const rows: BulkUrlScanRow[] = [];
    let validCount = 0;
    let invalidCount = 0;
    let phishingCount = 0;
    let suspiciousCount = 0;
    let safeCount = 0;
    let riskSum = 0;

    normalizedInputs.forEach((rawInput, index) => {
      const createdAt = new Date().toISOString();
      const parsed = parseAndValidateUrl(rawInput);

      if (!parsed.valid) {
        invalidCount++;
        rows.push({
          index,
          input: rawInput,
          normalizedUrl: rawInput,
          valid: false,
          error: parsed.error || 'Malformed URL or domain.',
          domain: '—',
          subdomain: '',
          protocol: '—',
          hasIpAddress: false,
          urlLength: rawInput.length,
          subdomainCount: 0,
          suspiciousCharsCount: 0,
          entropy: 0,
          suspiciousTld: false,
          hasPunycode: false,
          brandImpersonation: null,
          keywordsDetected: [],
          signaturesMatched: ['Malformed Syntax'],
          riskScore: 0,
          confidence: 0,
          classification: 'Likely Safe',
          createdAt,
        });
        return;
      }

      const ml = engine.analyzeUrl(parsed.normalizedUrl);
      updateOfflineIndicators(store, ml.explanation.indicatorsTriggered);

      const id = ws.nextId++;
      const detail: UrlAnalysisResult = {
        id,
        url: parsed.normalizedUrl,
        protocol: ml.meta.protocol,
        domain: ml.meta.domain,
        subdomain: ml.meta.subdomain,
        path: ml.meta.path,
        hasIpAddress: ml.meta.hasIpAddress,
        urlLength: ml.meta.urlLength,
        subdomainCount: ml.meta.subdomainCount,
        suspiciousCharsCount: ml.meta.suspiciousCharsCount,
        entropy: ml.meta.entropy,
        keywordsDetected: ml.meta.keywordsDetected,
        explanation: ml.explanation,
        createdAt,
      };
      ws.details[id] = detail;
      ws.history.unshift({
        id,
        moduleType: 'url',
        referenceId: id,
        targetSummary: parsed.normalizedUrl.slice(0, 140),
        department: inferTargetDepartment(parsed.normalizedUrl),
        classification: ml.explanation.classification,
        riskScore: ml.explanation.riskScore,
        confidence: ml.explanation.confidence,
        topFeatures: ml.explanation.topFeatures,
        createdAt,
      });

      validCount++;
      riskSum += ml.explanation.riskScore;
      if (ml.explanation.classification === 'Likely Phishing') phishingCount++;
      else if (ml.explanation.classification === 'Suspicious') suspiciousCount++;
      else safeCount++;

      rows.push({
        index,
        input: rawInput,
        normalizedUrl: parsed.normalizedUrl,
        valid: true,
        domain: ml.meta.domain,
        subdomain: ml.meta.subdomain,
        protocol: ml.meta.protocol,
        hasIpAddress: ml.meta.hasIpAddress,
        urlLength: ml.meta.urlLength,
        subdomainCount: ml.meta.subdomainCount,
        suspiciousCharsCount: ml.meta.suspiciousCharsCount,
        entropy: ml.meta.entropy,
        suspiciousTld: ml.meta.suspiciousTld,
        hasPunycode: ml.meta.hasPunycode,
        brandImpersonation: ml.meta.brandImpersonation,
        keywordsDetected: ml.meta.keywordsDetected,
        signaturesMatched: ml.meta.signaturesMatched,
        riskScore: ml.explanation.riskScore,
        confidence: ml.explanation.confidence,
        classification: ml.explanation.classification,
        explanation: ml.explanation,
        resultId: id,
        createdAt,
      });
    });

    offlineRequestQueue.enqueue({
      jobId: `UB-${Date.now().toString().slice(-5)}`,
      moduleType: 'url',
      status: 'completed',
      durationMs: Number((performance.now() - start).toFixed(2)),
      timestamp: new Date().toISOString(),
    });
    saveStore(store);

    const payload: BulkUrlAnalyzeResponse = {
      results: rows,
      summary: {
        total: rows.length,
        validCount,
        invalidCount,
        phishingCount,
        suspiciousCount,
        safeCount,
        avgRiskScore: validCount > 0 ? Number((riskSum / validCount).toFixed(1)) : 0,
      },
    };
    return payload as T;
  }

  if (pathname === '/api/analyze/website' && method === 'POST') {
    const start = performance.now();
    const urlStr = String(body.url || '');
    const parsed = parseAndValidateUrl(urlStr);
    if (!parsed.valid) throw new Error(parsed.error || 'Invalid website URL.');
    const assessment = await engine.assessWebsite(parsed.normalizedUrl);
    updateOfflineIndicators(store, assessment.explanation.indicatorsTriggered);

    const id = ws.nextId++;
    const createdAt = new Date().toISOString();
    const result: WebsiteAssessmentResult = {
      id,
      ...assessment,
      createdAt,
    };
    ws.details[id] = result;
    ws.history.unshift({
      id,
      moduleType: 'website',
      referenceId: id,
      targetSummary: assessment.domain,
      department: inferTargetDepartment(`${assessment.domain} ${assessment.url}`),
      classification: assessment.explanation.classification,
      riskScore: assessment.explanation.riskScore,
      confidence: assessment.explanation.confidence,
      topFeatures: assessment.explanation.topFeatures,
      createdAt,
    });
    offlineRequestQueue.enqueue({
      jobId: `WB-${id}`,
      moduleType: 'website',
      status: 'completed',
      durationMs: Number((performance.now() - start).toFixed(2)),
      timestamp: createdAt,
    });
    saveStore(store);
    return result as T;
  }

  if (pathname === '/api/analyze/message' && method === 'POST') {
    const start = performance.now();
    const message = String(body.message || '').trim();
    if (message.length < 5) throw new Error('Please enter a message with at least 5 characters.');
    const safeChannel = ['SMS', 'Social Media DM', 'WhatsApp', 'Messaging App'].includes(String(body.channel || ''))
      ? String(body.channel)
      : 'SMS';
    const ml = engine.analyzeMessage(safeChannel, message);
    updateOfflineIndicators(store, ml.explanation.indicatorsTriggered);

    const id = ws.nextId++;
    const createdAt = new Date().toISOString();
    const result: MessageAnalysisResult = {
      id,
      channel: safeChannel,
      messagePreview: message.slice(0, 300),
      impersonationFlags: ml.impersonationFlags,
      paymentFlags: ml.paymentFlags,
      urgencyFlags: ml.urgencyFlags,
      offerFlags: ml.offerFlags,
      explanation: ml.explanation,
      createdAt,
    };
    ws.details[id] = result;
    ws.history.unshift({
      id,
      moduleType: 'message',
      referenceId: id,
      targetSummary: `[${safeChannel}] ${message.slice(0, 72)}`,
      department: inferTargetDepartment(message),
      classification: ml.explanation.classification,
      riskScore: ml.explanation.riskScore,
      confidence: ml.explanation.confidence,
      topFeatures: ml.explanation.topFeatures,
      createdAt,
    });
    offlineRequestQueue.enqueue({
      jobId: `MG-${id}`,
      moduleType: 'message',
      status: 'completed',
      durationMs: Number((performance.now() - start).toFixed(2)),
      timestamp: createdAt,
    });
    saveStore(store);
    return result as T;
  }

  if (pathname === '/api/history') {
    const mod = urlObj.searchParams.get('module');
    const cls = urlObj.searchParams.get('classification');
    const q = (urlObj.searchParams.get('q') || '').trim().toLowerCase();
    const records = ws.history.filter((r) => {
      if (mod && mod !== 'all' && r.moduleType !== mod) return false;
      if (cls && cls !== 'all' && r.classification !== cls) return false;
      if (q && !r.targetSummary.toLowerCase().includes(q)) return false;
      return true;
    });
    return { records } as T;
  }

  const detailMatch = pathname.match(/^\/api\/history\/(\d+)\/detail$/);
  if (detailMatch && method === 'GET') {
    const id = Number(detailMatch[1]);
    const rec = ws.history.find((r) => r.id === id);
    if (!rec) throw new Error('History entry not found.');
    const detail = ws.details[id] || {
      explanation: {
        riskScore: rec.riskScore,
        confidence: rec.confidence,
        classification: rec.classification,
        modelEnsemble: 'Offline ML Pipeline',
        summary: rec.targetSummary,
        disclaimer: 'Local cached analysis record.',
        topFeatures: rec.topFeatures,
        indicatorsTriggered: [],
        recommendations: ['Inspect the target carefully before sharing credentials or clicking links.'],
      },
    };
    return { record: rec, detail } as T;
  }

  const deleteMatch = pathname.match(/^\/api\/history\/(\d+)$/);
  if (deleteMatch && method === 'DELETE') {
    const id = Number(deleteMatch[1]);
    ws.history = ws.history.filter((r) => r.id !== id);
    delete ws.details[id];
    saveStore(store);
    return { deleted: true } as T;
  }

  if (pathname === '/api/intelligence/models') {
    return { models: engine.evaluationMetrics } as T;
  }

  if (pathname === '/api/intelligence/dsa') {
    const hashMap = new ThreatIndicatorHashMap();
    store.indicators.forEach((ind) => hashMap.upsert(ind));
    const pq = new AlertPriorityQueue();
    const stack = new AnalysisHistoryStack();
    ws.history.slice(0, 40).forEach((r) => {
      pq.push({
        id: r.id,
        moduleType: r.moduleType,
        targetSummary: r.targetSummary,
        riskScore: r.riskScore,
        classification: r.classification,
        createdAt: r.createdAt,
      });
    });
    [...ws.history.slice(0, 8)].reverse().forEach((r) => stack.push(r));

    const snapshot: DsaSnapshot = {
      hashMapStats: {
        size: hashMap.size(),
        loadFactor: Number((hashMap.size() / 32).toFixed(2)),
        sampleBuckets: [...store.indicators].sort((a, b) => b.occurrences - a.occurrences).slice(0, 12),
      },
      priorityQueueAlerts: pq.topK(6),
      requestQueueRecent: offlineRequestQueue.snapshot().slice(0, 8),
      historyStackTop: stack.peekTop(6),
      threatGraph: offlineThreatGraph.toSerializable(),
      complexities: DSA_COMPLEXITIES,
    };
    return snapshot as T;
  }

  if (pathname === '/api/intelligence/binary-search' && method === 'POST') {
    const minRisk = Math.max(0, Math.min(100, Number(body.minRisk || 50)));
    const search = binarySearchHistoryByMinRisk(ws.history, minRisk);
    return { minRisk, ...search } as T;
  }

  const bfsMatch = pathname.match(/^\/api\/intelligence\/graph-bfs\/(.+)$/);
  if (bfsMatch) {
    const nodeId = decodeURIComponent(bfsMatch[1]);
    return {
      startNode: nodeId,
      cluster: offlineThreatGraph.bfsCluster(nodeId).slice(0, 8),
    } as T;
  }

  if (pathname === '/api/reports') {
    return { reports: ws.reports } as T;
  }

  if (pathname === '/api/reports/generate' && method === 'POST') {
    const from = String(body.dateFrom || '2020-01-01');
    const to = String(body.dateTo || '2099-12-31');
    const records = ws.history.filter((r) => {
      const d = r.createdAt.slice(0, 10);
      return d >= from && d <= to;
    });
    const phishingCount = records.filter((r) => r.classification === 'Likely Phishing').length;
    const suspiciousCount = records.filter((r) => r.classification === 'Suspicious').length;
    const safeCount = records.filter((r) => r.classification === 'Likely Safe').length;
    const avg =
      records.length > 0
        ? Number((records.reduce((acc, r) => acc + r.riskScore, 0) / records.length).toFixed(1))
        : 0;
    const report: SecurityReportRecord = {
      id: ws.reports.length + 1,
      title: String(body.title || `Threat Summary Report (${from} to ${to})`).trim().slice(0, 120),
      reportType: String(body.reportType || 'Executive Threat Audit').trim().slice(0, 60),
      dateFrom: from,
      dateTo: to,
      totalScanned: records.length,
      phishingCount,
      suspiciousCount,
      safeCount,
      averageRiskScore: avg,
      createdAt: new Date().toISOString(),
    };
    ws.reports.unshift(report);
    saveStore(store);
    return { report, records } as T;
  }

  if (pathname === '/api/awareness/progress' && method === 'GET') {
    return { progress: ws.awareness } as T;
  }

  if (pathname === '/api/awareness/progress' && method === 'POST') {
    const lessonId = String(body.lessonId || '');
    if (!lessonId) throw new Error('Lesson identifier is required.');
    const existing = ws.awareness.find((a) => a.lessonId === lessonId);
    const quizScore = Math.max(0, Number(body.quizScore || 0));
    const quizTotal = Math.max(0, Number(body.quizTotal || 0));
    if (existing) {
      existing.completed = Boolean(body.completed);
      existing.quizScore = Math.max(existing.quizScore, quizScore);
      existing.quizTotal = quizTotal;
      existing.updatedAt = new Date().toISOString();
    } else {
      ws.awareness.push({
        lessonId,
        completed: Boolean(body.completed),
        quizScore,
        quizTotal,
        updatedAt: new Date().toISOString(),
      });
    }
    saveStore(store);
    return { saved: true } as T;
  }

  if (pathname === '/api/simulations/stats' && method === 'GET') {
    const totalAttempts = ws.simulations.length;
    const correctCount = ws.simulations.filter((s) => s.isCorrect).length;
    const payload: SimulationStatsResponse = {
      attempts: ws.simulations,
      summary: {
        totalAttempts,
        correctCount,
        accuracyRate: totalAttempts > 0 ? Number(((correctCount / totalAttempts) * 100).toFixed(1)) : 0,
        scenariosCompleted: new Set(ws.simulations.map((s) => s.scenarioId)).size,
        totalCluesSpotted: ws.simulations.reduce((sum, s) => sum + s.cluesSpotted, 0),
      },
    };
    return payload as T;
  }

  if (pathname === '/api/simulations/attempt' && method === 'POST') {
    const scenarioId = String(body.scenarioId || '');
    if (!scenarioId) throw new Error('Scenario ID is required.');
    const rec: SimulationAttemptRecord = {
      id: ws.simulations.length + 1,
      scenarioId,
      selectedVerdict: body.selectedVerdict === 'legitimate' ? 'legitimate' : 'phishing',
      isCorrect: Boolean(body.isCorrect),
      cluesSpotted: Math.max(0, Number(body.cluesSpotted || 0)),
      cluesTotal: Math.max(0, Number(body.cluesTotal || 0)),
      difficulty: (['Beginner', 'Intermediate', 'Advanced'].includes(String(body.difficulty))
        ? body.difficulty
        : 'Intermediate') as 'Beginner' | 'Intermediate' | 'Advanced',
      createdAt: new Date().toISOString(),
    };
    ws.simulations.unshift(rec);
    saveStore(store);
    return { id: rec.id, saved: true } as T;
  }

  throw new Error(`Offline route not handled: ${pathname}`);
}
