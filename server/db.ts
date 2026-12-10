import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'phishnet.db');

export const db = new DatabaseSync(DB_PATH);

db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

export const KNOWN_DEPARTMENTS = [
  'Finance & Payroll',
  'IT & Helpdesk',
  'Executive Office',
  'Academic Faculty',
  'Admissions & Student Aid',
  'Human Resources',
  'Operations & Logistics',
  'General Campus',
] as const;

export function inferTargetDepartment(text: string, explicitDepartment?: string): string {
  if (explicitDepartment && KNOWN_DEPARTMENTS.includes(explicitDepartment as (typeof KNOWN_DEPARTMENTS)[number])) {
    return explicitDepartment;
  }
  const lower = text.toLowerCase();
  if (/(wire|invoice|billing|payroll|salary|bank|gift card|payment|tax|refund|treasury|fee|paypal|docusign)/.test(lower)) {
    return 'Finance & Payroll';
  }
  if (/(ceo|director|board|executive|confidential|president|dean|chancellor)/.test(lower)) {
    return 'Executive Office';
  }
  if (/(password|mfa|vpn|login|sso|oauth|helpdesk|portal|verify|credential|token|account|support|admin|microsoftonline|ssl)/.test(lower)) {
    return 'IT & Helpdesk';
  }
  if (/(cs402|prof\.|professor|lecture|syllabus|lab|exam|research|university\.edu|faculty|owasp)/.test(lower)) {
    return 'Academic Faculty';
  }
  if (/(student|scholarship|tuition|grant|admissions|campus|financial aid|enrollment)/.test(lower)) {
    return 'Admissions & Student Aid';
  }
  if (/(hr|benefits|onboarding|resume|employee|leave|policy|staff)/.test(lower)) {
    return 'Human Resources';
  }
  if (/(parcel|usps|delivery|shipping|courier|vendor|warehouse|procurement)/.test(lower)) {
    return 'Operations & Logistics';
  }
  return 'General Campus';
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
    for (const row of legacyRows) {
      const inferred = inferTargetDepartment(row.target_summary);
      if (inferred !== 'General Campus') {
        updateDept.run(inferred, row.id);
      }
    }
  }

  seedInitialThreatIndicators();
}

function seedInitialThreatIndicators(): void {
  const countRow = db.prepare('SELECT COUNT(*) AS count FROM threat_indicators').get() as { count: number };
  if (countRow && countRow.count > 0) return;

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

  for (const row of indicators) {
    insert.run(...row);
  }
}

export function recordThreatIndicatorHit(
  indicator: string,
  indicatorType: string,
  severity: 'low' | 'medium' | 'high' | 'critical',
  weight: number,
  category: string
): void {
  const existing = db.prepare('SELECT id FROM threat_indicators WHERE indicator = ?').get(indicator);
  if (existing) {
    db.prepare(`
      UPDATE threat_indicators
      SET occurrences = occurrences + 1, last_seen = datetime('now')
      WHERE indicator = ?
    `).run(indicator);
  } else {
    db.prepare(`
      INSERT INTO threat_indicators (indicator, indicator_type, severity, weight, category, occurrences)
      VALUES (?, ?, ?, ?, ?, 1)
    `).run(indicator, indicatorType, severity, weight, category);
  }
}
