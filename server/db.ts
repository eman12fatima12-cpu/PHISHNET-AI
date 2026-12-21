import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { inferTargetDepartment, KNOWN_DEPARTMENTS } from '../src/utils/departmentClassifier.ts';

export { inferTargetDepartment, KNOWN_DEPARTMENTS };

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'phishnet.db');

export const db = new DatabaseSync(DB_PATH);

// High-concurrency SQLite tuning: WAL + memory-mapped reads + 64MB page cache + relaxed checkpoint spikes
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA synchronous = NORMAL;');
db.exec('PRAGMA busy_timeout = 10000;');
db.exec('PRAGMA cache_size = -64000;');
db.exec('PRAGMA mmap_size = 268435456;');
db.exec('PRAGMA wal_autocheckpoint = 1000;');
db.exec('PRAGMA temp_store = MEMORY;');
db.exec('PRAGMA foreign_keys = ON;');

let txDepth = 0;

export function runInTransaction<T>(fn: () => T): T {
  if (txDepth > 0) {
    return fn();
  }
  txDepth++;
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // ignore rollback error if transaction already closed
    }
    throw err;
  } finally {
    txDepth--;
  }
}

export function initializeDatabase(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'Security Analyst',
      organization TEXT NOT NULL DEFAULT 'University InfoSec Lab',
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS email_analyses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      subject TEXT NOT NULL,
      sender TEXT NOT NULL,
      body_preview TEXT NOT NULL,
      extracted_links_json TEXT NOT NULL,
      urgency_signals_json TEXT NOT NULL,
      impersonation_signals_json TEXT NOT NULL,
      classification TEXT NOT NULL,
      confidence REAL NOT NULL,
      risk_score REAL NOT NULL,
      explanation_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS url_analyses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      url TEXT NOT NULL,
      protocol TEXT NOT NULL,
      domain TEXT NOT NULL,
      subdomain TEXT NOT NULL,
      path TEXT NOT NULL,
      has_ip INTEGER NOT NULL,
      url_length INTEGER NOT NULL,
      subdomain_count INTEGER NOT NULL,
      suspicious_chars_count INTEGER NOT NULL,
      entropy REAL NOT NULL,
      keywords_json TEXT NOT NULL,
      classification TEXT NOT NULL,
      confidence REAL NOT NULL,
      risk_score REAL NOT NULL,
      explanation_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS website_assessments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      url TEXT NOT NULL,
      domain TEXT NOT NULL,
      https_enabled INTEGER NOT NULL,
      tls_summary_json TEXT NOT NULL,
      domain_patterns_json TEXT NOT NULL,
      risk_indicators_json TEXT NOT NULL,
      classification TEXT NOT NULL,
      confidence REAL NOT NULL,
      risk_score REAL NOT NULL,
      explanation_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS message_analyses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      channel TEXT NOT NULL,
      message_preview TEXT NOT NULL,
      impersonation_flags_json TEXT NOT NULL,
      payment_flags_json TEXT NOT NULL,
      urgency_flags_json TEXT NOT NULL,
      offer_flags_json TEXT NOT NULL,
      classification TEXT NOT NULL,
      confidence REAL NOT NULL,
      risk_score REAL NOT NULL,
      explanation_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS threat_indicators (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      indicator TEXT NOT NULL UNIQUE,
      indicator_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      weight REAL NOT NULL,
      category TEXT NOT NULL,
      occurrences INTEGER NOT NULL DEFAULT 1,
      last_seen TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS analysis_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      module_type TEXT NOT NULL,
      reference_id INTEGER NOT NULL,
      target_summary TEXT NOT NULL,
      department TEXT NOT NULL DEFAULT 'General Campus',
      classification TEXT NOT NULL,
      risk_score REAL NOT NULL,
      confidence REAL NOT NULL,
      top_features_json TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS security_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      report_type TEXT NOT NULL,
      date_from TEXT NOT NULL,
      date_to TEXT NOT NULL,
      total_scanned INTEGER NOT NULL,
      phishing_count INTEGER NOT NULL,
      suspicious_count INTEGER NOT NULL,
      safe_count INTEGER NOT NULL,
      average_risk_score REAL NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS awareness_progress (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      lesson_id TEXT NOT NULL,
      completed INTEGER NOT NULL DEFAULT 0,
      quiz_score INTEGER NOT NULL DEFAULT 0,
      quiz_total INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(user_id, lesson_id),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS simulation_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      scenario_id TEXT NOT NULL,
      selected_verdict TEXT NOT NULL,
      is_correct INTEGER NOT NULL,
      clues_spotted INTEGER NOT NULL DEFAULT 0,
      clues_total INTEGER NOT NULL DEFAULT 0,
      difficulty TEXT NOT NULL DEFAULT 'Medium',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    -- Composite B-tree indexes eliminate full table scans across 20,000+ concurrent user workspaces
    CREATE INDEX IF NOT EXISTS idx_analysis_history_user_created
      ON analysis_history (user_id, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_analysis_history_user_module_created
      ON analysis_history (user_id, module_type, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_analysis_history_user_class_created
      ON analysis_history (user_id, classification, created_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS idx_email_analyses_user_id
      ON email_analyses (user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_url_analyses_user_id
      ON url_analyses (user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_website_assessments_user_id
      ON website_assessments (user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_message_analyses_user_id
      ON message_analyses (user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_security_reports_user_id
      ON security_reports (user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_simulation_attempts_user_id
      ON simulation_attempts (user_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_awareness_progress_user_id
      ON awareness_progress (user_id, lesson_id);
    CREATE INDEX IF NOT EXISTS idx_threat_indicators_occ_weight
      ON threat_indicators (occurrences DESC, weight DESC);
  `);

  // Safe migration for existing SQLite databases created prior to department tracking
  const historyColumns = db.prepare('PRAGMA table_info(analysis_history)').all() as Array<{ name: string }>;
  if (!historyColumns.some((col) => col.name === 'department')) {
    db.exec("ALTER TABLE analysis_history ADD COLUMN department TEXT NOT NULL DEFAULT 'General Campus';");
  }

  const legacyRows = db
    .prepare("SELECT id, target_summary FROM analysis_history WHERE department IN ('General', 'General Campus')")
    .all() as Array<{ id: number; target_summary: string }>;
  if (legacyRows.length > 0) {
    const updateDept = db.prepare('UPDATE analysis_history SET department = ? WHERE id = ?');
    runInTransaction(() => {
      for (const row of legacyRows) {
        const inferred = inferTargetDepartment(row.target_summary);
        if (inferred !== 'General Campus') {
          updateDept.run(inferred, row.id);
        }
      }
    });
  }

  seedInitialThreatIndicators();
  initCachedStatements();
}

function seedInitialThreatIndicators(): void {
  const countRow = db.prepare('SELECT 1 AS exists_flag FROM threat_indicators LIMIT 1').get();
  if (countRow) return;

  const indicators: Array<[string, string, string, number, string, number]> = [
    ['urgent_account_suspension', 'linguistic', 'critical', 0.92, 'Urgency Framing', 18],
    ['verify_credentials_now', 'linguistic', 'critical', 0.89, 'Credential Harvest', 24],
    ['ip_literal_hostname', 'structural', 'high', 0.86, 'URL Anomaly', 9],
    ['typosquatted_brand_domain', 'domain', 'critical', 0.94, 'Brand Impersonation', 14],
    ['punycode_homoglyph', 'domain', 'high', 0.88, 'Homoglyph Attack', 6],
    ['suspicious_tld_cluster', 'domain', 'medium', 0.68, 'Domain Risk', 21],
    ['unencrypted_http_login', 'transport', 'high', 0.81, 'Transport Security', 15],
    ['gift_card_wire_request', 'behavioral', 'critical', 0.95, 'Payment Fraud', 12],
    ['otp_code_solicitation', 'behavioral', 'critical', 0.91, 'Account Takeover', 11],
    ['excessive_subdomain_depth', 'structural', 'medium', 0.64, 'URL Obfuscation', 13],
    ['at_symbol_url_redirect', 'structural', 'high', 0.84, 'URL Obfuscation', 5],
    ['lookalike_sender_mismatch', 'header', 'high', 0.87, 'Spoofing', 16],
  ];

  const insert = db.prepare(`
    INSERT OR IGNORE INTO threat_indicators (indicator, indicator_type, severity, weight, category, occurrences)
    VALUES (?, ?, ?, ?, ?, ?)
  `);

  runInTransaction(() => {
    for (const row of indicators) {
      insert.run(...row);
    }
  });
}

let upsertIndicatorStmt: ReturnType<DatabaseSync['prepare']> | null = null;

function initCachedStatements(): void {
  upsertIndicatorStmt = db.prepare(`
    INSERT INTO threat_indicators (indicator, indicator_type, severity, weight, category, occurrences, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
    ON CONFLICT(indicator) DO UPDATE SET
      occurrences = threat_indicators.occurrences + excluded.occurrences,
      last_seen = datetime('now')
  `);
}

// Batched in-memory indicator hit aggregator eliminates per-scan global write contention on threat_indicators
interface PendingIndicatorHit {
  indicatorType: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  weight: number;
  category: string;
  count: number;
}

const MAX_PENDING_INDICATORS = 500;
const pendingIndicatorHits = new Map<string, PendingIndicatorHit>();
let flushTimer: NodeJS.Timeout | null = null;

function scheduleIndicatorFlush(): void {
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    flushThreatIndicatorHits();
  }, 2000);
  if (typeof flushTimer.unref === 'function') {
    flushTimer.unref();
  }
}

export function bufferThreatIndicatorHit(
  indicator: string,
  indicatorType: string,
  severity: 'low' | 'medium' | 'high' | 'critical',
  weight: number,
  category: string
): void {
  if (!indicator) return;
  const safeKey = indicator.slice(0, 96);
  const existing = pendingIndicatorHits.get(safeKey);
  if (existing) {
    existing.count++;
    return;
  }
  if (pendingIndicatorHits.size >= MAX_PENDING_INDICATORS) {
    return;
  }
  pendingIndicatorHits.set(safeKey, {
    indicatorType,
    severity,
    weight,
    category,
    count: 1,
  });
  scheduleIndicatorFlush();
}

export function flushThreatIndicatorHits(): void {
  if (pendingIndicatorHits.size === 0) return;
  if (!upsertIndicatorStmt) {
    initCachedStatements();
  }
  const stmt = upsertIndicatorStmt!;
  const batch = Array.from(pendingIndicatorHits.entries());
  pendingIndicatorHits.clear();

  try {
    runInTransaction(() => {
      for (const [indicator, meta] of batch) {
        stmt.run(indicator, meta.indicatorType, meta.severity, meta.weight, meta.category, meta.count);
      }
    });
  } catch {
    // Re-queue counts safely on transient SQLite lock contention
    for (const [indicator, meta] of batch) {
      const prev = pendingIndicatorHits.get(indicator);
      if (prev) {
        prev.count += meta.count;
      } else if (pendingIndicatorHits.size < MAX_PENDING_INDICATORS) {
        pendingIndicatorHits.set(indicator, meta);
      }
    }
    scheduleIndicatorFlush();
  }
}

export function recordThreatIndicatorHit(
  indicator: string,
  indicatorType: string,
  severity: 'low' | 'medium' | 'high' | 'critical',
  weight: number,
  category: string
): void {
  bufferThreatIndicatorHit(indicator, indicatorType, severity, weight, category);
}
