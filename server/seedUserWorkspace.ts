import { db, runInTransaction } from './db.ts';
import { mlEngine } from './ml/engine.ts';

interface SeedEmailRow {
  subject: string;
  sender: string;
  bodyPreview: string;
  extractedLinksJson: string;
  urgencySignalsJson: string;
  impersonationSignalsJson: string;
  classification: string;
  confidence: number;
  riskScore: number;
  explanationJson: string;
  topFeaturesJson: string;
  summary: string;
  department: string;
  dateModifier: string;
}

interface SeedUrlRow {
  url: string;
  protocol: string;
  domain: string;
  subdomain: string;
  path: string;
  hasIp: number;
  urlLength: number;
  subdomainCount: number;
  suspiciousCharsCount: number;
  entropy: number;
  keywordsJson: string;
  classification: string;
  confidence: number;
  riskScore: number;
  explanationJson: string;
  topFeaturesJson: string;
  department: string;
  dateModifier: string;
}

interface SeedMessageRow {
  channel: string;
  messagePreview: string;
  impersonationFlagsJson: string;
  paymentFlagsJson: string;
  urgencyFlagsJson: string;
  offerFlagsJson: string;
  classification: string;
  confidence: number;
  riskScore: number;
  explanationJson: string;
  topFeaturesJson: string;
  summary: string;
  department: string;
  dateModifier: string;
}

interface PreparedSeedTemplates {
  emails: SeedEmailRow[];
  urls: SeedUrlRow[];
  messages: SeedMessageRow[];
}

// Precompute seed ML inferences once per process instead of running 17 ML pipelines on every user signup
let cachedTemplates: PreparedSeedTemplates | null = null;

function getSeedTemplates(): PreparedSeedTemplates {
  if (cachedTemplates) return cachedTemplates;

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

  const emails: SeedEmailRow[] = sampleEmails.map((item) => {
    const result = mlEngine.analyzeEmail(item.subject, item.sender, item.body);
    return {
      subject: item.subject,
      sender: item.sender,
      bodyPreview: item.body.slice(0, 240),
      extractedLinksJson: JSON.stringify(result.extractedLinks),
      urgencySignalsJson: JSON.stringify(result.urgencySignals),
      impersonationSignalsJson: JSON.stringify(result.impersonationSignals),
      classification: result.explanation.classification,
      confidence: result.explanation.confidence,
      riskScore: result.explanation.riskScore,
      explanationJson: JSON.stringify(result.explanation),
      topFeaturesJson: JSON.stringify(result.explanation.topFeatures),
      summary: `${item.subject} (${item.sender})`,
      department: item.department,
      dateModifier: `-${item.daysAgo} days`,
    };
  });

  const sampleUrls = [
    { url: 'https://login.microsoftonline.auth-verify-portal.tk/oauth2/token', department: 'IT & Helpdesk', daysAgo: 16 },
    { url: 'http://185.220.101.4/wp-admin/bank-of-america/login.htm', department: 'Finance & Payroll', daysAgo: 10 },
    { url: 'https://student-tuition-refund.xyz/claim?session=9021', department: 'Admissions & Student Aid', daysAgo: 6 },
    { url: 'https://owasp.org/www-project-top-ten/', department: 'Academic Faculty', daysAgo: 4 },
    { url: 'https://sso-vpn-gateway-support.top/auth', department: 'IT & Helpdesk', daysAgo: 1 },
  ];

  const urls: SeedUrlRow[] = sampleUrls.map((item) => {
    const result = mlEngine.analyzeUrl(item.url);
    return {
      url: item.url,
      protocol: result.meta.protocol,
      domain: result.meta.domain,
      subdomain: result.meta.subdomain,
      path: result.meta.path,
      hasIp: result.meta.hasIpAddress ? 1 : 0,
      urlLength: result.meta.urlLength,
      subdomainCount: result.meta.subdomainCount,
      suspiciousCharsCount: result.meta.suspiciousCharsCount,
      entropy: result.meta.entropy,
      keywordsJson: JSON.stringify(result.meta.keywordsDetected),
      classification: result.explanation.classification,
      confidence: result.explanation.confidence,
      riskScore: result.explanation.riskScore,
      explanationJson: JSON.stringify(result.explanation),
      topFeaturesJson: JSON.stringify(result.explanation.topFeatures),
      department: item.department,
      dateModifier: `-${item.daysAgo} days`,
    };
  });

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

  const messages: SeedMessageRow[] = sampleMessages.map((item) => {
    const result = mlEngine.analyzeMessage(item.channel, item.message);
    return {
      channel: item.channel,
      messagePreview: item.message.slice(0, 240),
      impersonationFlagsJson: JSON.stringify(result.impersonationFlags),
      paymentFlagsJson: JSON.stringify(result.paymentFlags),
      urgencyFlagsJson: JSON.stringify(result.urgencyFlags),
      offerFlagsJson: JSON.stringify(result.offerFlags),
      classification: result.explanation.classification,
      confidence: result.explanation.confidence,
      riskScore: result.explanation.riskScore,
      explanationJson: JSON.stringify(result.explanation),
      topFeaturesJson: JSON.stringify(result.explanation.topFeatures),
      summary: `[${item.channel}] ${item.message.slice(0, 72)}...`,
      department: item.department,
      dateModifier: `-${item.daysAgo} days`,
    };
  });

  cachedTemplates = { emails, urls, messages };
  return cachedTemplates;
}

let hasHistoryStmt: ReturnType<typeof db.prepare> | null = null;
let insertEmailStmt: ReturnType<typeof db.prepare> | null = null;
let insertUrlStmt: ReturnType<typeof db.prepare> | null = null;
let insertMessageStmt: ReturnType<typeof db.prepare> | null = null;
let insertHistoryStmt: ReturnType<typeof db.prepare> | null = null;

function ensureStatements() {
  if (hasHistoryStmt) return;
  hasHistoryStmt = db.prepare('SELECT 1 FROM analysis_history WHERE user_id = ? LIMIT 1');
  insertEmailStmt = db.prepare(`
    INSERT INTO email_analyses (
      user_id, subject, sender, body_preview, extracted_links_json,
      urgency_signals_json, impersonation_signals_json, classification,
      confidence, risk_score, explanation_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
  `);
  insertUrlStmt = db.prepare(`
    INSERT INTO url_analyses (
      user_id, url, protocol, domain, subdomain, path, has_ip, url_length,
      subdomain_count, suspicious_chars_count, entropy, keywords_json,
      classification, confidence, risk_score, explanation_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
  `);
  insertMessageStmt = db.prepare(`
    INSERT INTO message_analyses (
      user_id, channel, message_preview, impersonation_flags_json,
      payment_flags_json, urgency_flags_json, offer_flags_json,
      classification, confidence, risk_score, explanation_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
  `);
  insertHistoryStmt = db.prepare(`
    INSERT INTO analysis_history (
      user_id, module_type, reference_id, target_summary, department, classification,
      risk_score, confidence, top_features_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
  `);
}

export function seedInitialWorkspaceForUser(userId: number): void {
  ensureStatements();
  if (hasHistoryStmt!.get(userId)) return;

  const templates = getSeedTemplates();

  runInTransaction(() => {
    for (const item of templates.emails) {
      const info = insertEmailStmt!.run(
        userId,
        item.subject,
        item.sender,
        item.bodyPreview,
        item.extractedLinksJson,
        item.urgencySignalsJson,
        item.impersonationSignalsJson,
        item.classification,
        item.confidence,
        item.riskScore,
        item.explanationJson,
        item.dateModifier
      );
      insertHistoryStmt!.run(
        userId,
        'email',
        Number(info.lastInsertRowid),
        item.summary,
        item.department,
        item.classification,
        item.riskScore,
        item.confidence,
        item.topFeaturesJson,
        item.dateModifier
      );
    }

    for (const item of templates.urls) {
      const info = insertUrlStmt!.run(
        userId,
        item.url,
        item.protocol,
        item.domain,
        item.subdomain,
        item.path,
        item.hasIp,
        item.urlLength,
        item.subdomainCount,
        item.suspiciousCharsCount,
        item.entropy,
        item.keywordsJson,
        item.classification,
        item.confidence,
        item.riskScore,
        item.explanationJson,
        item.dateModifier
      );
      insertHistoryStmt!.run(
        userId,
        'url',
        Number(info.lastInsertRowid),
        item.url,
        item.department,
        item.classification,
        item.riskScore,
        item.confidence,
        item.topFeaturesJson,
        item.dateModifier
      );
    }

    for (const item of templates.messages) {
      const info = insertMessageStmt!.run(
        userId,
        item.channel,
        item.messagePreview,
        item.impersonationFlagsJson,
        item.paymentFlagsJson,
        item.urgencyFlagsJson,
        item.offerFlagsJson,
        item.classification,
        item.confidence,
        item.riskScore,
        item.explanationJson,
        item.dateModifier
      );
      insertHistoryStmt!.run(
        userId,
        'message',
        Number(info.lastInsertRowid),
        item.summary,
        item.department,
        item.classification,
        item.riskScore,
        item.confidence,
        item.topFeaturesJson,
        item.dateModifier
      );
    }
  });
}
