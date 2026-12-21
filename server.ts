import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import zlib from 'node:zlib';
import { createServer as createViteServer } from 'vite';
import {
  bufferThreatIndicatorHit,
  db,
  flushThreatIndicatorHits,
  inferTargetDepartment,
  initializeDatabase,
  runInTransaction,
} from './server/db.ts';
import {
  AlertPriorityQueue,
  AnalysisHistoryStack,
  AnalysisRequestQueue,
  DSA_COMPLEXITIES,
  ThreatIndicatorGraph,
  ThreatIndicatorHashMap,
  binarySearchHistoryByMinRisk,
} from './server/dsa/structures.ts';
import { mlEngine } from './server/ml/engine.ts';
import { seedInitialWorkspaceForUser } from './server/seedUserWorkspace.ts';
import {
  clearSessionCookie,
  createAuthToken,
  extractAuthToken,
  getCachedUserById,
  hashPasswordAsync,
  invalidateCachedUserProfile,
  requireAuth,
  setCachedUserProfile,
  setSessionCookie,
  verifyAuthToken,
  verifyCsrfForCookieMutation,
  verifyPasswordAsync,
  type AuthenticatedRequest,
} from './server/security/auth.ts';
import { createRateLimiter, inspectTlsMetadataSafely, parseAndValidateUrl } from './server/security/urlGuard.ts';
import type {
  BulkUrlAnalyzeResponse,
  BulkUrlScanRow,
  DashboardOverview,
  EmailAnalysisResult,
  ExplainableReport,
  FeatureAttribution,
  HistoryRecord,
  ScannerModuleType,
  SimulationAttemptRecord,
  SimulationStatsResponse,
  ThreatAnalyticsResponse,
  ThreatClassification,
  ThreatIndicatorEntry,
} from './src/types/phishnet.ts';
import { parseEmailTextFields } from './src/utils/emailHeaderParser.ts';

initializeDatabase();
mlEngine.setTlsInspector(inspectTlsMetadataSafely);

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));

// Lightweight async gzip compression for JSON API payloads >= 1 KB
app.use('/api', (req, res, next) => {
  const acceptEncoding = String(req.headers['accept-encoding'] || '');
  if (!acceptEncoding.includes('gzip') || req.method === 'HEAD') {
    next();
    return;
  }
  const origJson = res.json.bind(res);
  res.json = ((body: unknown) => {
    let serialized: string;
    try {
      serialized = JSON.stringify(body);
    } catch {
      return origJson({ error: 'Failed to serialize response payload.' });
    }
    if (serialized.length < 1024 || res.headersSent) {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      return res.send(serialized);
    }
    zlib.gzip(Buffer.from(serialized, 'utf8'), { level: 1 }, (err, compressed) => {
      if (err || res.headersSent) {
        if (!res.headersSent) {
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.send(serialized);
        }
        return;
      }
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Vary', 'Accept-Encoding');
      res.setHeader('Content-Length', String(compressed.length));
      res.end(compressed);
    });
    return res;
  }) as typeof res.json;
  next();
});

// Express 4 wrapper so rejected async handlers never hang requests or crash the process
function asyncHandler(
  fn: (req: AuthenticatedRequest, res: express.Response, next: express.NextFunction) => Promise<void>
): express.RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req as AuthenticatedRequest, res, next)).catch(next);
  };
}

// Pre-compiled SQLite statements eliminate repeated SQL parsing overhead under 20,000+ concurrent users
const stmtHasAnyUser = db.prepare('SELECT 1 AS exists_flag FROM users LIMIT 1');
const stmtSelectUserIdByEmail = db.prepare('SELECT id FROM users WHERE email = ?');
const stmtSelectUserByEmail = db.prepare(
  'SELECT id, email, full_name, role, organization, password_hash, salt, created_at FROM users WHERE email = ?'
);
const stmtInsertUser = db.prepare(`
  INSERT INTO users (email, full_name, role, organization, password_hash, salt)
  VALUES (?, ?, 'Security Analyst', ?, ?, ?)
`);
const stmtUpdateUserProfile = db.prepare(
  'UPDATE users SET full_name = ?, organization = ?, role = ? WHERE id = ?'
);
const stmtSelectHistoryByUser = db.prepare(`
  SELECT id, module_type, reference_id, target_summary, department, classification,
         risk_score, confidence, top_features_json, created_at
  FROM analysis_history
  WHERE user_id = ?
  ORDER BY created_at DESC, id DESC
  LIMIT ?
`);
const stmtInsertEmailAnalysis = db.prepare(`
  INSERT INTO email_analyses (
    user_id, subject, sender, body_preview, extracted_links_json,
    urgency_signals_json, impersonation_signals_json, classification,
    confidence, risk_score, explanation_json
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtInsertUrlAnalysis = db.prepare(`
  INSERT INTO url_analyses (
    user_id, url, protocol, domain, subdomain, path, has_ip, url_length,
    subdomain_count, suspicious_chars_count, entropy, keywords_json,
    classification, confidence, risk_score, explanation_json
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtInsertWebsiteAssessment = db.prepare(`
  INSERT INTO website_assessments (
    user_id, url, domain, https_enabled, tls_summary_json,
    domain_patterns_json, risk_indicators_json, classification,
    confidence, risk_score, explanation_json
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtInsertMessageAnalysis = db.prepare(`
  INSERT INTO message_analyses (
    user_id, channel, message_preview, impersonation_flags_json,
    payment_flags_json, urgency_flags_json, offer_flags_json,
    classification, confidence, risk_score, explanation_json
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtInsertHistoryRow = db.prepare(`
  INSERT INTO analysis_history (
    user_id, module_type, reference_id, target_summary, department, classification,
    risk_score, confidence, top_features_json
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtDeleteHistoryRow = db.prepare('DELETE FROM analysis_history WHERE id = ? AND user_id = ?');
const stmtSelectThreatIndicators = db.prepare(`
  SELECT id, indicator, indicator_type, severity, weight, category, occurrences, last_seen
  FROM threat_indicators
  ORDER BY occurrences DESC, weight DESC
`);
const stmtSelectReportsByUser = db.prepare(`
  SELECT id, title, report_type, date_from, date_to, total_scanned,
         phishing_count, suspicious_count, safe_count, average_risk_score, created_at
  FROM security_reports
  WHERE user_id = ?
  ORDER BY id DESC
`);
const stmtInsertReport = db.prepare(`
  INSERT INTO security_reports (
    user_id, title, report_type, date_from, date_to, total_scanned,
    phishing_count, suspicious_count, safe_count, average_risk_score
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectAwarenessByUser = db.prepare(
  'SELECT lesson_id, completed, quiz_score, quiz_total, updated_at FROM awareness_progress WHERE user_id = ?'
);
const stmtUpsertAwareness = db.prepare(`
  INSERT INTO awareness_progress (user_id, lesson_id, completed, quiz_score, quiz_total, updated_at)
  VALUES (?, ?, ?, ?, ?, datetime('now'))
  ON CONFLICT(user_id, lesson_id) DO UPDATE SET
    completed = excluded.completed,
    quiz_score = MAX(awareness_progress.quiz_score, excluded.quiz_score),
    quiz_total = excluded.quiz_total,
    updated_at = datetime('now')
`);
const stmtSelectSimulationsByUser = db.prepare(`
  SELECT id, scenario_id, selected_verdict, is_correct, clues_spotted, clues_total, difficulty, created_at
  FROM simulation_attempts
  WHERE user_id = ?
  ORDER BY id DESC
  LIMIT 100
`);
const stmtInsertSimulation = db.prepare(`
  INSERT INTO simulation_attempts (
    user_id, scenario_id, selected_verdict, is_correct, clues_spotted, clues_total, difficulty
  ) VALUES (?, ?, ?, ?, ?, ?, ?)
`);
const stmtSelectHistoryById = db.prepare(
  'SELECT id, module_type, reference_id, target_summary, classification, risk_score, confidence, created_at FROM analysis_history WHERE id = ? AND user_id = ?'
);
const stmtSelectEmailDetail = db.prepare(
  'SELECT subject, sender, body_preview, extracted_links_json, urgency_signals_json, impersonation_signals_json, explanation_json FROM email_analyses WHERE id = ? AND user_id = ?'
);
const stmtSelectUrlDetail = db.prepare(
  'SELECT url, protocol, domain, subdomain, path, has_ip, url_length, entropy, keywords_json, explanation_json FROM url_analyses WHERE id = ? AND user_id = ?'
);
const stmtSelectWebsiteDetail = db.prepare(
  'SELECT url, domain, https_enabled, tls_summary_json, domain_patterns_json, risk_indicators_json, explanation_json FROM website_assessments WHERE id = ? AND user_id = ?'
);
const stmtSelectMessageDetail = db.prepare(
  'SELECT channel, message_preview, impersonation_flags_json, payment_flags_json, urgency_flags_json, offer_flags_json, explanation_json FROM message_analyses WHERE id = ? AND user_id = ?'
);

// Bounded LRU inference caches prevent redundant ML scoring for repeated URLs/demo scans across thousands of users
function createLruCache<V>(maxSize: number) {
  const map = new Map<string, V>();
  return {
    get(key: string): V | undefined {
      const value = map.get(key);
      if (value === undefined) return undefined;
      map.delete(key);
      map.set(key, value);
      return value;
    },
    set(key: string, value: V): void {
      if (map.has(key)) map.delete(key);
      else if (map.size >= maxSize) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) map.delete(oldest);
      }
      map.set(key, value);
    },
  };
}

const urlMlCache = createLruCache<ReturnType<typeof mlEngine.analyzeUrl>>(2000);
const demoScanCache = createLruCache<Record<string, unknown>>(500);

function analyzeUrlCached(normalizedUrl: string): ReturnType<typeof mlEngine.analyzeUrl> {
  const hit = urlMlCache.get(normalizedUrl);
  if (hit) return hit;
  const computed = mlEngine.analyzeUrl(normalizedUrl);
  urlMlCache.set(normalizedUrl, computed);
  return computed;
}

// Global DSA structures updated in real time as scans execute
const requestQueue = new AnalysisRequestQueue();
const threatGraph = new ThreatIndicatorGraph();

function initializeThreatGraphFromDb(): void {
  const rows = db
    .prepare('SELECT indicator, category, weight FROM threat_indicators ORDER BY occurrences DESC LIMIT 200')
    .all() as Array<{ indicator: string; category: string; weight: number }>;

  for (const row of rows) {
    threatGraph.addNode(row.indicator, row.indicator.replace(/_/g, ' '), row.category, row.weight);
  }

  // Establish initial domain co-occurrence edges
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
    threatGraph.addCoOccurrence(a, b);
  }
}

initializeThreatGraphFromDb();

function updateDsaForIndicators(indicators: string[]): void {
  const len = Math.min(indicators.length, 16);
  for (let i = 0; i < len; i++) {
    const ind = indicators[i];
    bufferThreatIndicatorHit(ind, 'ml_signal', 'high', 0.85, 'Detected Pattern');
    for (let j = i + 1; j < len; j++) {
      threatGraph.addCoOccurrence(ind, indicators[j]);
    }
  }
}

function mapHistoryRows(userId: number, limit = 100): HistoryRecord[] {
  const rows = stmtSelectHistoryByUser.all(userId, limit) as Array<{
    id: number;
    module_type: ScannerModuleType;
    reference_id: number;
    target_summary: string;
    department: string;
    classification: ThreatClassification;
    risk_score: number;
    confidence: number;
    top_features_json: string;
    created_at: string;
  }>;

  return rows.map((r) => ({
    id: r.id,
    moduleType: r.module_type,
    referenceId: r.reference_id,
    targetSummary: r.target_summary,
    department: r.department || 'General Campus',
    classification: r.classification,
    riskScore: Number(r.risk_score),
    confidence: Number(r.confidence),
    topFeatures: safeJsonParse<FeatureAttribution[]>(r.top_features_json, []),
    createdAt: r.created_at,
  }));
}

function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

const authLimiter = createRateLimiter(200, 60_000);
const scanLimiter = createRateLimiter(400, 60_000);
const batchScanLimiter = createRateLimiter(200, 60_000);

// PUBLIC STATUS & DEMO PREVIEW
app.get('/api/health', (_req, res) => {
  const hasUsers = Boolean(stmtHasAnyUser.get());
  res.json({ status: 'ok', hasUsers });
});

app.get('/api/public/model-benchmarks', (_req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.json({
    models: mlEngine.evaluationMetrics,
    complexities: DSA_COMPLEXITIES,
  });
});

app.post('/api/public/demo-scan', scanLimiter, (req, res) => {
  const { mode, input } = req.body as { mode?: string; input?: string };
  if (!input || typeof input !== 'string' || input.trim().length < 4 || input.length > 4000) {
    res.status(400).json({ error: 'Provide a sample string between 4 and 4000 characters.' });
    return;
  }

  const cacheKey = `${mode === 'url' ? 'u' : 'e'}:${input.trim()}`;
  const cached = demoScanCache.get(cacheKey);
  if (cached) {
    res.json(cached);
    return;
  }

  if (mode === 'url') {
    const parsed = parseAndValidateUrl(input);
    if (!parsed.valid) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const result = analyzeUrlCached(parsed.normalizedUrl);
    const payload = { mode: 'url', explanation: result.explanation, meta: result.meta };
    demoScanCache.set(cacheKey, payload);
    res.json(payload);
    return;
  }

  const parsedEmail = parseEmailTextFields(input);
  const result = mlEngine.analyzeEmail(parsedEmail.subject, parsedEmail.sender, parsedEmail.body);
  const payload = { mode: 'email', explanation: result.explanation };
  demoScanCache.set(cacheKey, payload);
  res.json(payload);
});

// AUTH ROUTES
app.post('/api/auth/register', authLimiter, asyncHandler(async (req, res) => {
  const { email, fullName, organization, password } = req.body as {
    email?: string;
    fullName?: string;
    organization?: string;
    password?: string;
  };

  if (!email || !fullName || !password) {
    res.status(400).json({ error: 'Full name, email, and password are required.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (password.length < 8) {
    res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    return;
  }

  const existing = stmtSelectUserIdByEmail.get(normalizedEmail);
  if (existing) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const { hash, salt } = await hashPasswordAsync(password);
  const safeName = fullName.trim().slice(0, 80);
  const safeOrg = (organization || 'University InfoSec Lab').trim().slice(0, 100);

  let userId: number;
  try {
    const info = stmtInsertUser.run(normalizedEmail, safeName, safeOrg, hash, salt);
    userId = Number(info.lastInsertRowid);
  } catch {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  seedInitialWorkspaceForUser(userId);

  const token = createAuthToken(userId, normalizedEmail);
  const user = getCachedUserById(userId);
  if (!user) {
    res.status(500).json({ error: 'Failed to load newly created user profile.' });
    return;
  }

  setSessionCookie(res, token);
  res.status(201).json({ token, user });
}));

app.post('/api/auth/login', authLimiter, asyncHandler(async (req, res) => {
  const { email, password } = req.body as { email?: string; password?: string };
  if (!email || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const row = stmtSelectUserByEmail.get(normalizedEmail) as
    | {
        id: number;
        email: string;
        full_name: string;
        role: string;
        organization: string;
        password_hash: string;
        salt: string;
        created_at: string;
      }
    | undefined;

  if (!row || !(await verifyPasswordAsync(password, row.password_hash, row.salt))) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const user = {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    organization: row.organization,
    createdAt: row.created_at,
  };
  setCachedUserProfile(user);

  const token = createAuthToken(row.id, row.email);
  setSessionCookie(res, token);
  res.json({ token, user });
}));

app.get('/api/auth/session', (req, res) => {
  const extracted = extractAuthToken(req);
  if (!extracted) {
    res.json({ authenticated: false, token: null, user: null });
    return;
  }

  const payload = verifyAuthToken(extracted.token);
  if (!payload) {
    clearSessionCookie(res);
    res.json({ authenticated: false, token: null, user: null });
    return;
  }

  const user = getCachedUserById(payload.uid);
  if (!user) {
    clearSessionCookie(res);
    res.json({ authenticated: false, token: null, user: null });
    return;
  }

  const refreshedToken = createAuthToken(user.id, user.email);
  setSessionCookie(res, refreshedToken);
  res.json({ authenticated: true, token: refreshedToken, user });
});

app.post('/api/auth/logout', (req, res) => {
  const extracted = extractAuthToken(req);
  if (extracted?.source === 'cookie' && !verifyCsrfForCookieMutation(req)) {
    res.status(403).json({ error: 'Cross-site request validation failed.' });
    return;
  }
  clearSessionCookie(res);
  res.json({ loggedOut: true });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({ user: req.user });
});

app.patch('/api/auth/profile', requireAuth, (req: AuthenticatedRequest, res) => {
  const { fullName, organization, role } = req.body as {
    fullName?: string;
    organization?: string;
    role?: string;
  };
  if (!fullName || fullName.trim().length < 2) {
    res.status(400).json({ error: 'Full name must be at least 2 characters.' });
    return;
  }
  stmtUpdateUserProfile.run(
    fullName.trim().slice(0, 80),
    (organization || 'University InfoSec Lab').trim().slice(0, 100),
    (role || 'Security Analyst').trim().slice(0, 60),
    req.user!.id
  );
  invalidateCachedUserProfile(req.user!.id);
  const updated = getCachedUserById(req.user!.id);
  res.json({ user: updated });
});

// DASHBOARD OVERVIEW
app.get('/api/dashboard/overview', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.user!.id;
  const records = mapHistoryRows(userId, 250);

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
  const priorityQueue = new AlertPriorityQueue();

  for (const r of records) {
    riskSum += r.riskScore;
    const dateKey = r.createdAt.slice(0, 10);
    if (!timelineMap.has(dateKey)) {
      timelineMap.set(dateKey, { phishing: 0, suspicious: 0, safe: 0 });
    }
    const dayBucket = timelineMap.get(dateKey)!;
    const modBucket = moduleBuckets[r.moduleType];

    if (r.classification === 'Likely Phishing') {
      phishingDetected++;
      dayBucket.phishing++;
      if (modBucket) modBucket.phishing++;
    } else if (r.classification === 'Suspicious') {
      suspiciousDetected++;
      dayBucket.suspicious++;
      if (modBucket) modBucket.suspicious++;
    } else {
      safeAnalyzed++;
      dayBucket.safe++;
      if (modBucket) modBucket.safe++;
    }

    if (r.riskScore >= 35) {
      priorityQueue.push({
        id: r.id,
        moduleType: r.moduleType,
        targetSummary: r.targetSummary,
        riskScore: r.riskScore,
        classification: r.classification,
        createdAt: r.createdAt,
      });
    }
  }

  const totalScans = records.length;
  const avgRiskScore = totalScans > 0 ? Number((riskSum / totalScans).toFixed(1)) : 0;

  const byModule = [
    { module: 'Email', ...moduleBuckets.email },
    { module: 'URL', ...moduleBuckets.url },
    { module: 'Website', ...moduleBuckets.website },
    { module: 'Message', ...moduleBuckets.message },
  ];

  const timeline = Array.from(timelineMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-10)
    .map(([date, counts]) => ({ date, ...counts }));

  const insights: string[] = [];
  if (phishingDetected > 0) {
    insights.push(
      `${phishingDetected} high-risk phishing artifact(s) detected across your workspace, prioritized via the binary max-heap alert queue.`
    );
  }
  if (moduleBuckets.email.phishing >= moduleBuckets.url.phishing && totalScans > 0) {
    insights.push('Email credential-harvesting and urgency framing remain the primary vector in recent scans.');
  } else {
    insights.push('URL and web-domain lookalike structures represent an active risk vector requiring domain verification.');
  }
  insights.push(
    `All 4 trained classifiers operate with zero data leakage on stratified splits (Email NLP F1: ${mlEngine.evaluationMetrics[0]?.f1Score ?? 0}%).`
  );

  const payload: DashboardOverview = {
    totals: {
      totalScans,
      phishingDetected,
      suspiciousDetected,
      safeAnalyzed,
      avgRiskScore,
    },
    byModule,
    timeline,
    recentHistory: records.slice(0, 7),
    priorityAlerts: priorityQueue.topK(5),
    insights,
  };

  res.json(payload);
});

// HISTORICAL ANALYTICS & DEPARTMENT THREAT TELEMETRY
app.get('/api/dashboard/analytics', requireAuth, (req: AuthenticatedRequest, res) => {
  const userId = req.user!.id;
  const rawDays = String(req.query.days || '30').toLowerCase();
  const rawModule = String(req.query.module || 'all').toLowerCase();

  const windowDays: number | 'all' =
    rawDays === 'all' ? 'all' : [7, 14, 30, 90].includes(Number(rawDays)) ? Number(rawDays) : 30;
  const moduleFilter: 'all' | ScannerModuleType = ['email', 'url', 'website', 'message'].includes(rawModule)
    ? (rawModule as ScannerModuleType)
    : 'all';

  const allRecords = mapHistoryRows(userId, 1000);
  const cutoffDate =
    windowDays === 'all'
      ? null
      : new Date(Date.now() - windowDays * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);

  const filtered = allRecords.filter((r) => {
    const recDate = r.createdAt.slice(0, 10);
    if (cutoffDate && recDate < cutoffDate) return false;
    if (moduleFilter !== 'all' && r.moduleType !== moduleFilter) return false;
    return true;
  });

  let phishingCount = 0;
  let suspiciousCount = 0;
  let safeCount = 0;
  let riskSum = 0;

  const trendMap = new Map<
    string,
    { phishing: number; suspicious: number; safe: number; riskSum: number; total: number }
  >();
  const deptMap = new Map<
    string,
    { phishing: number; suspicious: number; safe: number; riskSum: number; total: number }
  >();
  const vectorMap: Record<
    ScannerModuleType,
    { label: string; phishing: number; suspicious: number; safe: number; total: number }
  > = {
    email: { label: 'Email', phishing: 0, suspicious: 0, safe: 0, total: 0 },
    url: { label: 'URL', phishing: 0, suspicious: 0, safe: 0, total: 0 },
    website: { label: 'Website', phishing: 0, suspicious: 0, safe: 0, total: 0 },
    message: { label: 'Message', phishing: 0, suspicious: 0, safe: 0, total: 0 },
  };

  for (const r of filtered) {
    riskSum += r.riskScore;
    const dateKey = r.createdAt.slice(0, 10);
    const deptKey = r.department || 'General Campus';

    if (!trendMap.has(dateKey)) {
      trendMap.set(dateKey, { phishing: 0, suspicious: 0, safe: 0, riskSum: 0, total: 0 });
    }
    if (!deptMap.has(deptKey)) {
      deptMap.set(deptKey, { phishing: 0, suspicious: 0, safe: 0, riskSum: 0, total: 0 });
    }

    const t = trendMap.get(dateKey)!;
    const d = deptMap.get(deptKey)!;
    const v = vectorMap[r.moduleType];

    t.total++;
    t.riskSum += r.riskScore;
    d.total++;
    d.riskSum += r.riskScore;
    if (v) v.total++;

    if (r.classification === 'Likely Phishing') {
      phishingCount++;
      t.phishing++;
      d.phishing++;
      if (v) v.phishing++;
    } else if (r.classification === 'Suspicious') {
      suspiciousCount++;
      t.suspicious++;
      d.suspicious++;
      if (v) v.suspicious++;
    } else {
      safeCount++;
      t.safe++;
      d.safe++;
      if (v) v.safe++;
    }
  }

  const totalScans = filtered.length;
  const pct = (part: number, whole: number) => (whole > 0 ? Number(((part / whole) * 100).toFixed(1)) : 0);

  const trends = Array.from(trendMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([date, b]) => ({
      date,
      phishing: b.phishing,
      suspicious: b.suspicious,
      safe: b.safe,
      total: b.total,
      avgRiskScore: Number((b.riskSum / b.total).toFixed(1)),
      phishingRate: pct(b.phishing + b.suspicious, b.total),
    }));

  const classificationRates = [
    {
      classification: 'Likely Phishing' as ThreatClassification,
      count: phishingCount,
      rate: pct(phishingCount, totalScans),
      color: '#F43F5E',
    },
    {
      classification: 'Suspicious' as ThreatClassification,
      count: suspiciousCount,
      rate: pct(suspiciousCount, totalScans),
      color: '#F59E0B',
    },
    {
      classification: 'Likely Safe' as ThreatClassification,
      count: safeCount,
      rate: pct(safeCount, totalScans),
      color: '#10B981',
    },
  ];

  const vectorRates = (Object.keys(vectorMap) as ScannerModuleType[]).map((modKey) => {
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
  });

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

  const topAttackedDepartment =
    departmentStats.find((d) => d.phishing > 0 || d.suspicious > 0)?.department ||
    departmentStats[0]?.department ||
    'None Yet';

  const analyticsPayload: ThreatAnalyticsResponse = {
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
      topAttackedDepartment,
    },
    trends,
    classificationRates,
    vectorRates,
    departmentStats,
  };

  res.json(analyticsPayload);
});

function executeAndPersistEmailAnalysis(
  userId: number,
  rawContent: string,
  explicitSubject?: string,
  explicitSender?: string,
  explicitReplyTo?: string
): EmailAnalysisResult {
  const start = performance.now();
  // Strip null bytes / unsafe control chars
  const sanitized = rawContent.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  const cleanSubject = typeof explicitSubject === 'string' ? explicitSubject.replace(/[\x00-\x1F\x7F]/g, '') : undefined;
  const cleanSender = typeof explicitSender === 'string' ? explicitSender.replace(/[\x00-\x1F\x7F]/g, '') : undefined;
  const cleanReplyTo = typeof explicitReplyTo === 'string' ? explicitReplyTo.replace(/[\x00-\x1F\x7F]/g, '') : undefined;

  const parsed = parseEmailTextFields(sanitized, cleanSubject, cleanSender, cleanReplyTo);
  const ml = mlEngine.analyzeEmail(parsed.subject, parsed.sender, parsed.body, parsed.replyTo);
  updateDsaForIndicators(ml.explanation.indicatorsTriggered);

  const targetSummary = `${parsed.subject.slice(0, 64)} (${parsed.sender.slice(0, 40)})`;
  const department = inferTargetDepartment(`${parsed.subject} ${parsed.sender} ${parsed.body}`);

  const refId = runInTransaction(() => {
    const info = stmtInsertEmailAnalysis.run(
      userId,
      parsed.subject.slice(0, 180),
      parsed.sender.slice(0, 140),
      parsed.body.slice(0, 300),
      JSON.stringify(ml.extractedLinks),
      JSON.stringify(ml.urgencySignals),
      JSON.stringify(ml.impersonationSignals),
      ml.explanation.classification,
      ml.explanation.confidence,
      ml.explanation.riskScore,
      JSON.stringify(ml.explanation)
    );
    const id = Number(info.lastInsertRowid);
    stmtInsertHistoryRow.run(
      userId,
      'email',
      id,
      targetSummary,
      department,
      ml.explanation.classification,
      ml.explanation.riskScore,
      ml.explanation.confidence,
      JSON.stringify(ml.explanation.topFeatures)
    );
    return id;
  });

  const durationMs = Number((performance.now() - start).toFixed(2));
  requestQueue.enqueue({
    jobId: `EM-${refId}`,
    moduleType: 'email',
    status: 'completed',
    durationMs,
    timestamp: new Date().toISOString(),
  });

  return {
    id: refId,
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
    createdAt: new Date().toISOString(),
  };
}

// MODULE 1: EMAIL PHISHING DETECTOR
app.post('/api/analyze/email', requireAuth, scanLimiter, (req: AuthenticatedRequest, res) => {
  const { subject, sender, replyTo, content } = req.body as {
    subject?: string;
    sender?: string;
    replyTo?: string;
    content?: string;
  };

  if (!content || typeof content !== 'string' || content.trim().length < 10) {
    res.status(400).json({ error: 'Please paste email content or upload a valid .txt email file (minimum 10 characters).' });
    return;
  }
  if (content.length > 250_000) {
    res.status(400).json({ error: 'Email content exceeds the 250 KB safety limit.' });
    return;
  }

  const analysis = executeAndPersistEmailAnalysis(req.user!.id, content, subject, sender, replyTo);
  res.json(analysis);
});

// MODULE 1B: BATCH CSV/EML EMAIL QUEUE ANALYZER
app.post('/api/analyze/email/batch', requireAuth, batchScanLimiter, (req: AuthenticatedRequest, res) => {
  const { items } = req.body as {
    items?: Array<{
      subject?: string;
      sender?: string;
      replyTo?: string;
      content?: string;
    }>;
  };

  if (!Array.isArray(items) || items.length === 0) {
    res.status(400).json({ error: 'Provide at least one email sample in the batch queue.' });
    return;
  }
  if (items.length > 20) {
    res.status(400).json({ error: 'Batch requests are capped at 20 samples per chunk.' });
    return;
  }

  const results: Array<{ index: number; result: EmailAnalysisResult }> = [];
  const errors: Array<{ index: number; error: string }> = [];

  try {
    runInTransaction(() => {
      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        if (!item || typeof item !== 'object') {
          errors.push({ index: i, error: 'Invalid sample payload.' });
          continue;
        }
        const rawContent = typeof item.content === 'string' ? item.content : '';
        const subjectStr = typeof item.subject === 'string' ? item.subject : '';
        if (rawContent.trim().length < 6 && subjectStr.trim().length < 6) {
          errors.push({ index: i, error: 'Email body or subject is too short (minimum 6 characters).' });
          continue;
        }
        if (rawContent.length > 120_000) {
          errors.push({ index: i, error: 'Email sample exceeds the 120 KB per-sample batch limit.' });
          continue;
        }

        const effectiveContent = rawContent.trim().length >= 6 ? rawContent : subjectStr;
        const result = executeAndPersistEmailAnalysis(
          req.user!.id,
          effectiveContent,
          item.subject,
          item.sender,
          item.replyTo
        );
        results.push({ index: i, result });
      }
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Batch email analysis transaction failed.',
    });
    return;
  }

  res.json({ results, errors });
});

// MODULE 2: INTELLIGENT URL ANALYZER
app.post('/api/analyze/url', requireAuth, scanLimiter, (req: AuthenticatedRequest, res) => {
  const start = performance.now();
  const { url } = req.body as { url?: string };
  if (!url || typeof url !== 'string') {
    res.status(400).json({ error: 'URL input is required.' });
    return;
  }

  const parsed = parseAndValidateUrl(url);
  if (!parsed.valid) {
    res.status(400).json({ error: parsed.error || 'Invalid URL.' });
    return;
  }

  const ml = analyzeUrlCached(parsed.normalizedUrl);
  updateDsaForIndicators(ml.explanation.indicatorsTriggered);

  const urlDepartment = inferTargetDepartment(parsed.normalizedUrl);
  const refId = runInTransaction(() => {
    const info = stmtInsertUrlAnalysis.run(
      req.user!.id,
      parsed.normalizedUrl,
      ml.meta.protocol,
      ml.meta.domain,
      ml.meta.subdomain,
      ml.meta.path,
      ml.meta.hasIpAddress ? 1 : 0,
      ml.meta.urlLength,
      ml.meta.subdomainCount,
      ml.meta.suspiciousCharsCount,
      ml.meta.entropy,
      JSON.stringify(ml.meta.keywordsDetected),
      ml.explanation.classification,
      ml.explanation.confidence,
      ml.explanation.riskScore,
      JSON.stringify(ml.explanation)
    );
    const id = Number(info.lastInsertRowid);
    stmtInsertHistoryRow.run(
      req.user!.id,
      'url',
      id,
      parsed.normalizedUrl.slice(0, 140),
      urlDepartment,
      ml.explanation.classification,
      ml.explanation.riskScore,
      ml.explanation.confidence,
      JSON.stringify(ml.explanation.topFeatures)
    );
    return id;
  });

  requestQueue.enqueue({
    jobId: `UR-${refId}`,
    moduleType: 'url',
    status: 'completed',
    durationMs: Number((performance.now() - start).toFixed(2)),
    timestamp: new Date().toISOString(),
  });

  res.json({
    id: refId,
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
    createdAt: new Date().toISOString(),
  });
});

// MODULE 2B: BULK URL & DOMAIN SIMULTANEOUS SCANNER
app.post('/api/analyze/url/batch', requireAuth, batchScanLimiter, (req: AuthenticatedRequest, res) => {
  const start = performance.now();
  const { urls } = req.body as { urls?: unknown };

  if (!Array.isArray(urls) || urls.length === 0) {
    res.status(400).json({ error: 'Provide between 1 and 50 URLs or domains to scan.' });
    return;
  }

  const normalizedInputs = urls
    .filter((u): u is string => typeof u === 'string')
    .map((u) => u.trim())
    .filter(Boolean)
    .slice(0, 50);

  if (normalizedInputs.length === 0) {
    res.status(400).json({ error: 'Provide at least one non-empty URL or domain.' });
    return;
  }

  const rows: BulkUrlScanRow[] = [];
  let validCount = 0;
  let invalidCount = 0;
  let phishingCount = 0;
  let suspiciousCount = 0;
  let safeCount = 0;
  let riskSum = 0;

  try {
    runInTransaction(() => {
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

        const ml = analyzeUrlCached(parsed.normalizedUrl);
        updateDsaForIndicators(ml.explanation.indicatorsTriggered);

        const info = stmtInsertUrlAnalysis.run(
          req.user!.id,
          parsed.normalizedUrl,
          ml.meta.protocol,
          ml.meta.domain,
          ml.meta.subdomain,
          ml.meta.path,
          ml.meta.hasIpAddress ? 1 : 0,
          ml.meta.urlLength,
          ml.meta.subdomainCount,
          ml.meta.suspiciousCharsCount,
          ml.meta.entropy,
          JSON.stringify(ml.meta.keywordsDetected),
          ml.explanation.classification,
          ml.explanation.confidence,
          ml.explanation.riskScore,
          JSON.stringify(ml.explanation)
        );

        const refId = Number(info.lastInsertRowid);
        const urlDepartment = inferTargetDepartment(parsed.normalizedUrl);
        stmtInsertHistoryRow.run(
          req.user!.id,
          'url',
          refId,
          parsed.normalizedUrl.slice(0, 140),
          urlDepartment,
          ml.explanation.classification,
          ml.explanation.riskScore,
          ml.explanation.confidence,
          JSON.stringify(ml.explanation.topFeatures)
        );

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
          resultId: refId,
          createdAt,
        });
      });
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Bulk URL scan failed.',
    });
    return;
  }

  requestQueue.enqueue({
    jobId: `UB-${Date.now().toString().slice(-5)}`,
    moduleType: 'url',
    status: 'completed',
    durationMs: Number((performance.now() - start).toFixed(2)),
    timestamp: new Date().toISOString(),
  });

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

  res.json(payload);
});

// MODULE 3: FAKE WEBSITE DETECTION
app.post('/api/analyze/website', requireAuth, scanLimiter, asyncHandler(async (req: AuthenticatedRequest, res) => {
  const start = performance.now();
  const { url } = req.body as { url?: string };
  if (!url || typeof url !== 'string') {
    res.status(400).json({ error: 'Website URL is required.' });
    return;
  }

  const parsed = parseAndValidateUrl(url);
  if (!parsed.valid) {
    res.status(400).json({ error: parsed.error || 'Invalid website URL.' });
    return;
  }

  const assessment = await mlEngine.assessWebsite(parsed.normalizedUrl);
  updateDsaForIndicators(assessment.explanation.indicatorsTriggered);

  const websiteDepartment = inferTargetDepartment(`${assessment.domain} ${assessment.url}`);
  const refId = runInTransaction(() => {
    const info = stmtInsertWebsiteAssessment.run(
      req.user!.id,
      assessment.url,
      assessment.domain,
      assessment.httpsEnabled ? 1 : 0,
      JSON.stringify(assessment.tlsSummary),
      JSON.stringify(assessment.domainPatterns),
      JSON.stringify(assessment.riskIndicators),
      assessment.explanation.classification,
      assessment.explanation.confidence,
      assessment.explanation.riskScore,
      JSON.stringify(assessment.explanation)
    );
    const id = Number(info.lastInsertRowid);
    stmtInsertHistoryRow.run(
      req.user!.id,
      'website',
      id,
      assessment.domain,
      websiteDepartment,
      assessment.explanation.classification,
      assessment.explanation.riskScore,
      assessment.explanation.confidence,
      JSON.stringify(assessment.explanation.topFeatures)
    );
    return id;
  });

  requestQueue.enqueue({
    jobId: `WB-${refId}`,
    moduleType: 'website',
    status: 'completed',
    durationMs: Number((performance.now() - start).toFixed(2)),
    timestamp: new Date().toISOString(),
  });

  res.json({
    id: refId,
    ...assessment,
    createdAt: new Date().toISOString(),
  });
}));

// MODULE 4: FRAUDULENT MESSAGE DETECTION
app.post('/api/analyze/message', requireAuth, scanLimiter, (req: AuthenticatedRequest, res) => {
  const start = performance.now();
  const { channel, message } = req.body as { channel?: string; message?: string };

  if (!message || typeof message !== 'string' || message.trim().length < 5) {
    res.status(400).json({ error: 'Please enter a message with at least 5 characters.' });
    return;
  }
  if (message.length > 20_000) {
    res.status(400).json({ error: 'Message exceeds maximum 20,000 character length.' });
    return;
  }

  const safeChannel = ['SMS', 'Social Media DM', 'WhatsApp', 'Messaging App'].includes(channel || '')
    ? (channel as string)
    : 'SMS';

  const ml = mlEngine.analyzeMessage(safeChannel, message.trim());
  updateDsaForIndicators(ml.explanation.indicatorsTriggered);

  const messageDepartment = inferTargetDepartment(message);
  const refId = runInTransaction(() => {
    const info = stmtInsertMessageAnalysis.run(
      req.user!.id,
      safeChannel,
      message.trim().slice(0, 300),
      JSON.stringify(ml.impersonationFlags),
      JSON.stringify(ml.paymentFlags),
      JSON.stringify(ml.urgencyFlags),
      JSON.stringify(ml.offerFlags),
      ml.explanation.classification,
      ml.explanation.confidence,
      ml.explanation.riskScore,
      JSON.stringify(ml.explanation)
    );
    const id = Number(info.lastInsertRowid);
    stmtInsertHistoryRow.run(
      req.user!.id,
      'message',
      id,
      `[${safeChannel}] ${message.trim().slice(0, 72)}`,
      messageDepartment,
      ml.explanation.classification,
      ml.explanation.riskScore,
      ml.explanation.confidence,
      JSON.stringify(ml.explanation.topFeatures)
    );
    return id;
  });

  requestQueue.enqueue({
    jobId: `MG-${refId}`,
    moduleType: 'message',
    status: 'completed',
    durationMs: Number((performance.now() - start).toFixed(2)),
    timestamp: new Date().toISOString(),
  });

  res.json({
    id: refId,
    channel: safeChannel,
    messagePreview: message.trim().slice(0, 300),
    impersonationFlags: ml.impersonationFlags,
    paymentFlags: ml.paymentFlags,
    urgencyFlags: ml.urgencyFlags,
    offerFlags: ml.offerFlags,
    explanation: ml.explanation,
    createdAt: new Date().toISOString(),
  });
});

// HISTORY & DETAIL ROUTES
app.get('/api/history', requireAuth, (req: AuthenticatedRequest, res) => {
  const moduleFilter = typeof req.query.module === 'string' ? req.query.module : 'all';
  const classFilter = typeof req.query.classification === 'string' ? req.query.classification : 'all';
  const queryText = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const dateFrom = typeof req.query.dateFrom === 'string' ? req.query.dateFrom : '';
  const dateTo = typeof req.query.dateTo === 'string' ? req.query.dateTo : '';

  let records = mapHistoryRows(req.user!.id, 500);

  if (moduleFilter !== 'all') {
    records = records.filter((r) => r.moduleType === moduleFilter);
  }
  if (classFilter !== 'all') {
    records = records.filter((r) => r.classification === classFilter);
  }
  if (queryText) {
    records = records.filter((r) => r.targetSummary.toLowerCase().includes(queryText));
  }
  if (dateFrom) {
    records = records.filter((r) => r.createdAt.slice(0, 10) >= dateFrom);
  }
  if (dateTo) {
    records = records.filter((r) => r.createdAt.slice(0, 10) <= dateTo);
  }

  res.json({ records });
});

app.get('/api/history/:id/detail', requireAuth, (req: AuthenticatedRequest, res) => {
  const historyId = Number(req.params.id);
  if (!Number.isInteger(historyId) || historyId <= 0) {
    res.status(400).json({ error: 'Invalid record ID.' });
    return;
  }

  const row = stmtSelectHistoryById.get(historyId, req.user!.id) as
    | {
        id: number;
        module_type: ScannerModuleType;
        reference_id: number;
        target_summary: string;
        classification: ThreatClassification;
        risk_score: number;
        confidence: number;
        created_at: string;
      }
    | undefined;

  if (!row) {
    res.status(404).json({ error: 'Analysis record not found.' });
    return;
  }

  let explanation: ExplainableReport | null = null;
  let metadata: Record<string, unknown> = {};

  if (row.module_type === 'email') {
    const detail = stmtSelectEmailDetail.get(row.reference_id, req.user!.id) as Record<string, string> | undefined;
    if (detail) {
      explanation = safeJsonParse<ExplainableReport | null>(detail.explanation_json, null);
      metadata = {
        subject: detail.subject,
        sender: detail.sender,
        bodyPreview: detail.body_preview,
        extractedLinks: safeJsonParse(detail.extracted_links_json, []),
        urgencySignals: safeJsonParse(detail.urgency_signals_json, []),
        impersonationSignals: safeJsonParse(detail.impersonation_signals_json, []),
      };
    }
  } else if (row.module_type === 'url') {
    const detail = stmtSelectUrlDetail.get(row.reference_id, req.user!.id) as Record<string, unknown> | undefined;
    if (detail) {
      explanation = safeJsonParse<ExplainableReport | null>(String(detail.explanation_json), null);
      metadata = {
        url: detail.url,
        protocol: detail.protocol,
        domain: detail.domain,
        subdomain: detail.subdomain,
        path: detail.path,
        hasIpAddress: Boolean(detail.has_ip),
        urlLength: detail.url_length,
        entropy: detail.entropy,
        keywordsDetected: safeJsonParse(String(detail.keywords_json), []),
      };
    }
  } else if (row.module_type === 'website') {
    const detail = stmtSelectWebsiteDetail.get(row.reference_id, req.user!.id) as Record<string, unknown> | undefined;
    if (detail) {
      explanation = safeJsonParse<ExplainableReport | null>(String(detail.explanation_json), null);
      metadata = {
        url: detail.url,
        domain: detail.domain,
        httpsEnabled: Boolean(detail.https_enabled),
        tlsSummary: safeJsonParse(String(detail.tls_summary_json), {}),
        domainPatterns: safeJsonParse(String(detail.domain_patterns_json), []),
        riskIndicators: safeJsonParse(String(detail.risk_indicators_json), []),
      };
    }
  } else if (row.module_type === 'message') {
    const detail = stmtSelectMessageDetail.get(row.reference_id, req.user!.id) as Record<string, string> | undefined;
    if (detail) {
      explanation = safeJsonParse<ExplainableReport | null>(detail.explanation_json, null);
      metadata = {
        channel: detail.channel,
        messagePreview: detail.message_preview,
        impersonationFlags: safeJsonParse(detail.impersonation_flags_json, []),
        paymentFlags: safeJsonParse(detail.payment_flags_json, []),
        urgencyFlags: safeJsonParse(detail.urgency_flags_json, []),
        offerFlags: safeJsonParse(detail.offer_flags_json, []),
      };
    }
  }

  res.json({
    record: {
      id: row.id,
      moduleType: row.module_type,
      targetSummary: row.target_summary,
      classification: row.classification,
      riskScore: row.risk_score,
      confidence: row.confidence,
      createdAt: row.created_at,
    },
    explanation,
    metadata,
  });
});

app.delete('/api/history/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const historyId = Number(req.params.id);
  if (!Number.isInteger(historyId) || historyId <= 0) {
    res.status(400).json({ error: 'Invalid record ID.' });
    return;
  }

  const info = stmtDeleteHistoryRow.run(historyId, req.user!.id);

  if (Number(info.changes) === 0) {
    res.status(404).json({ error: 'History record not found.' });
    return;
  }

  res.json({ deleted: true });
});

// ML EVALUATION & DSA TELEMETRY ROUTES
app.get('/api/intelligence/models', requireAuth, (_req, res) => {
  res.json({ models: mlEngine.evaluationMetrics });
});

let cachedIndicatorsSnapshot: {
  size: number;
  loadFactor: number;
  sampleBuckets: ThreatIndicatorEntry[];
  expiresAt: number;
} | null = null;

function getThreatIndicatorsSnapshot() {
  const now = Date.now();
  if (cachedIndicatorsSnapshot && cachedIndicatorsSnapshot.expiresAt > now) {
    return cachedIndicatorsSnapshot;
  }
  const indicatorRows = stmtSelectThreatIndicators.all() as Array<{
    id: number;
    indicator: string;
    indicator_type: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    weight: number;
    category: string;
    occurrences: number;
    last_seen: string;
  }>;

  const hashMap = new ThreatIndicatorHashMap();
  for (const row of indicatorRows) {
    hashMap.upsert({
      id: row.id,
      indicator: row.indicator,
      indicatorType: row.indicator_type,
      severity: row.severity,
      weight: row.weight,
      category: row.category,
      occurrences: row.occurrences,
      lastSeen: row.last_seen,
    });
  }

  cachedIndicatorsSnapshot = {
    size: hashMap.size(),
    loadFactor: Number((hashMap.size() / 32).toFixed(2)),
    sampleBuckets: hashMap.entries().slice(0, 12),
    expiresAt: now + 2000,
  };
  return cachedIndicatorsSnapshot;
}

app.get('/api/intelligence/dsa', requireAuth, (req: AuthenticatedRequest, res) => {
  const indicatorStats = getThreatIndicatorsSnapshot();

  const records = mapHistoryRows(req.user!.id, 100);
  const priorityQueue = new AlertPriorityQueue();
  const historyStack = new AnalysisHistoryStack();

  for (const rec of [...records].reverse()) {
    historyStack.push(rec);
  }
  for (const rec of records) {
    priorityQueue.push({
      id: rec.id,
      moduleType: rec.moduleType,
      targetSummary: rec.targetSummary,
      riskScore: rec.riskScore,
      classification: rec.classification,
      createdAt: rec.createdAt,
    });
  }

  res.json({
    hashMapStats: {
      size: indicatorStats.size,
      loadFactor: indicatorStats.loadFactor,
      sampleBuckets: indicatorStats.sampleBuckets,
    },
    priorityQueueAlerts: priorityQueue.topK(6),
    requestQueueRecent: requestQueue.snapshot().slice(0, 8),
    historyStackTop: historyStack.peekTop(6),
    threatGraph: threatGraph.toSerializable(),
    complexities: DSA_COMPLEXITIES,
  });
});

app.post('/api/intelligence/binary-search', requireAuth, (req: AuthenticatedRequest, res) => {
  const minRisk = Number(req.body?.minRisk ?? 50);
  if (Number.isNaN(minRisk) || minRisk < 0 || minRisk > 100) {
    res.status(400).json({ error: 'Minimum risk threshold must be between 0 and 100.' });
    return;
  }
  const records = mapHistoryRows(req.user!.id, 500);
  const result = binarySearchHistoryByMinRisk(records, minRisk);
  res.json(result);
});

app.get('/api/intelligence/graph-bfs/:nodeId', requireAuth, (req, res) => {
  const nodeId = String(req.params.nodeId || '').trim();
  const cluster = threatGraph.bfsCluster(nodeId);
  res.json({ startNode: nodeId, cluster });
});

// SECURITY REPORTS
app.get('/api/reports', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = stmtSelectReportsByUser.all(req.user!.id) as Array<Record<string, unknown>>;

  res.json({
    reports: rows.map((r) => ({
      id: r.id,
      title: r.title,
      reportType: r.report_type,
      dateFrom: r.date_from,
      dateTo: r.date_to,
      totalScanned: r.total_scanned,
      phishingCount: r.phishing_count,
      suspiciousCount: r.suspicious_count,
      safeCount: r.safe_count,
      averageRiskScore: r.average_risk_score,
      createdAt: r.created_at,
    })),
  });
});

app.post('/api/reports/generate', requireAuth, (req: AuthenticatedRequest, res) => {
  const { title, reportType, dateFrom, dateTo } = req.body as {
    title?: string;
    reportType?: string;
    dateFrom?: string;
    dateTo?: string;
  };

  let records = mapHistoryRows(req.user!.id, 1000);
  const from = dateFrom || '2020-01-01';
  const to = dateTo || '2099-12-31';

  records = records.filter((r) => {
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

  const safeTitle = (title || `Threat Summary Report (${from} to ${to})`).trim().slice(0, 120);
  const safeType = (reportType || 'Executive Threat Audit').trim().slice(0, 60);

  const info = stmtInsertReport.run(
    req.user!.id,
    safeTitle,
    safeType,
    from,
    to,
    records.length,
    phishingCount,
    suspiciousCount,
    safeCount,
    avg
  );

  res.status(201).json({
    report: {
      id: Number(info.lastInsertRowid),
      title: safeTitle,
      reportType: safeType,
      dateFrom: from,
      dateTo: to,
      totalScanned: records.length,
      phishingCount,
      suspiciousCount,
      safeCount,
      averageRiskScore: avg,
      createdAt: new Date().toISOString(),
    },
    records,
  });
});

// SECURITY AWARENESS PROGRESS
app.get('/api/awareness/progress', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = stmtSelectAwarenessByUser.all(req.user!.id) as Array<{
    lesson_id: string;
    completed: number;
    quiz_score: number;
    quiz_total: number;
    updated_at: string;
  }>;

  res.json({
    progress: rows.map((r) => ({
      lessonId: r.lesson_id,
      completed: Boolean(r.completed),
      quizScore: r.quiz_score,
      quizTotal: r.quiz_total,
      updatedAt: r.updated_at,
    })),
  });
});

app.post('/api/awareness/progress', requireAuth, (req: AuthenticatedRequest, res) => {
  const { lessonId, completed, quizScore, quizTotal } = req.body as {
    lessonId?: string;
    completed?: boolean;
    quizScore?: number;
    quizTotal?: number;
  };

  if (!lessonId || typeof lessonId !== 'string') {
    res.status(400).json({ error: 'Lesson identifier is required.' });
    return;
  }

  stmtUpsertAwareness.run(
    req.user!.id,
    lessonId.slice(0, 64),
    completed ? 1 : 0,
    Math.max(0, Number(quizScore || 0)),
    Math.max(0, Number(quizTotal || 0))
  );

  res.json({ saved: true });
});

// PHISHING SIMULATION & SPEAR-PHISHING TRAINING
app.get('/api/simulations/stats', requireAuth, (req: AuthenticatedRequest, res) => {
  const rows = stmtSelectSimulationsByUser.all(req.user!.id) as Array<{
    id: number;
    scenario_id: string;
    selected_verdict: 'phishing' | 'legitimate';
    is_correct: number;
    clues_spotted: number;
    clues_total: number;
    difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
    created_at: string;
  }>;

  const attempts: SimulationAttemptRecord[] = rows.map((r) => ({
    id: r.id,
    scenarioId: r.scenario_id,
    selectedVerdict: r.selected_verdict,
    isCorrect: Boolean(r.is_correct),
    cluesSpotted: Number(r.clues_spotted),
    cluesTotal: Number(r.clues_total),
    difficulty: r.difficulty,
    createdAt: r.created_at,
  }));

  const totalAttempts = attempts.length;
  const correctCount = attempts.filter((a) => a.isCorrect).length;
  const scenariosCompleted = new Set(attempts.map((a) => a.scenarioId)).size;
  const totalCluesSpotted = attempts.reduce((sum, a) => sum + a.cluesSpotted, 0);

  const payload: SimulationStatsResponse = {
    attempts,
    summary: {
      totalAttempts,
      correctCount,
      accuracyRate: totalAttempts > 0 ? Number(((correctCount / totalAttempts) * 100).toFixed(1)) : 0,
      scenariosCompleted,
      totalCluesSpotted,
    },
  };

  res.json(payload);
});

app.post('/api/simulations/attempt', requireAuth, (req: AuthenticatedRequest, res) => {
  const { scenarioId, selectedVerdict, isCorrect, cluesSpotted, cluesTotal, difficulty } = req.body as {
    scenarioId?: string;
    selectedVerdict?: string;
    isCorrect?: boolean;
    cluesSpotted?: number;
    cluesTotal?: number;
    difficulty?: string;
  };

  if (!scenarioId || typeof scenarioId !== 'string') {
    res.status(400).json({ error: 'Scenario ID is required.' });
    return;
  }
  const safeVerdict = selectedVerdict === 'legitimate' ? 'legitimate' : 'phishing';
  const safeDifficulty = ['Beginner', 'Intermediate', 'Advanced'].includes(difficulty || '')
    ? (difficulty as 'Beginner' | 'Intermediate' | 'Advanced')
    : 'Intermediate';

  const info = stmtInsertSimulation.run(
    req.user!.id,
    scenarioId.slice(0, 64),
    safeVerdict,
    isCorrect ? 1 : 0,
    Math.max(0, Number(cluesSpotted || 0)),
    Math.max(0, Number(cluesTotal || 0)),
    safeDifficulty
  );

  res.status(201).json({ id: Number(info.lastInsertRowid), saved: true });
});

// API 404 JSON catch-all so unknown endpoints never return HTML
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// Global Express JSON error middleware (handles malformed JSON, payload limits, and unexpected errors cleanly)
app.use((err: Error & { status?: number; type?: string }, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (res.headersSent) return;
  if (err?.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'Invalid JSON request body.' });
    return;
  }
  if (err?.type === 'entity.too.large' || err?.status === 413) {
    res.status(413).json({ error: 'Request payload exceeds the 1 MB limit.' });
    return;
  }
  const status = typeof err?.status === 'number' && err.status >= 400 && err.status < 600 ? err.status : 500;
  res.status(status).json({ error: status >= 500 ? 'Internal server error. Please try again.' : err.message });
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection guarded:', reason instanceof Error ? reason.message : reason);
});

// VITE MIDDLEWARE OR PRODUCTION STATIC SERVING
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const httpServer = http.createServer(app);

  if (!isProd) {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distPath)) {
      app.use(
        express.static(distPath, {
          maxAge: '7d',
          setHeaders(res, filePath) {
            if (filePath.endsWith('.html') || filePath.endsWith('sw.js') || filePath.endsWith('manifest.webmanifest')) {
              res.setHeader('Cache-Control', 'no-cache');
            } else if (filePath.includes(`${path.sep}assets${path.sep}`)) {
              res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
            }
          },
        })
      );
      app.get('*', (_req, res) => {
        res.setHeader('Cache-Control', 'no-cache');
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  // Recycle HTTP keep-alive & prevent slowloris socket exhaustion under high concurrency
  httpServer.keepAliveTimeout = 65_000;
  httpServer.headersTimeout = 66_000;
  httpServer.requestTimeout = 30_000;
  httpServer.maxRequestsPerSocket = 1000;

  const flushAndExit = () => {
    flushThreatIndicatorHits();
    httpServer.close(() => process.exit(0));
  };
  process.once('SIGTERM', flushAndExit);
  process.once('SIGINT', flushAndExit);

  const PORT = 3000;
  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`PHISHNET AI server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
