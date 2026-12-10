import { db } from './db.ts';
import { mlEngine } from './ml/engine.ts';

export function seedInitialWorkspaceForUser(userId: number): void {
  const existing = db
    .prepare('SELECT COUNT(*) AS count FROM analysis_history WHERE user_id = ?')
    .get(userId) as { count: number };

  if (existing && existing.count > 0) return;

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
    const result = mlEngine.analyzeEmail(item.subject, item.sender, item.body);
    const info = db
      .prepare(`
        INSERT INTO email_analyses (
          user_id, subject, sender, body_preview, extracted_links_json,
          urgency_signals_json, impersonation_signals_json, classification,
          confidence, risk_score, explanation_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
      `)
      .run(
        userId,
        item.subject,
        item.sender,
        item.body.slice(0, 240),
        JSON.stringify(result.extractedLinks),
        JSON.stringify(result.urgencySignals),
        JSON.stringify(result.impersonationSignals),
        result.explanation.classification,
        result.explanation.confidence,
        result.explanation.riskScore,
        JSON.stringify(result.explanation),
        `-${item.daysAgo} days`
      );

    db.prepare(`
      INSERT INTO analysis_history (
        user_id, module_type, reference_id, target_summary, department, classification,
        risk_score, confidence, top_features_json, created_at
      ) VALUES (?, 'email', ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
    `).run(
      userId,
      Number(info.lastInsertRowid),
      `${item.subject} (${item.sender})`,
      item.department,
      result.explanation.classification,
      result.explanation.riskScore,
      result.explanation.confidence,
      JSON.stringify(result.explanation.topFeatures),
      `-${item.daysAgo} days`
    );
  }

  const sampleUrls = [
    { url: 'https://login.microsoftonline.auth-verify-portal.tk/oauth2/token', department: 'IT & Helpdesk', daysAgo: 16 },
    { url: 'http://185.220.101.4/wp-admin/bank-of-america/login.htm', department: 'Finance & Payroll', daysAgo: 10 },
    { url: 'https://student-tuition-refund.xyz/claim?session=9021', department: 'Admissions & Student Aid', daysAgo: 6 },
    { url: 'https://owasp.org/www-project-top-ten/', department: 'Academic Faculty', daysAgo: 4 },
    { url: 'https://sso-vpn-gateway-support.top/auth', department: 'IT & Helpdesk', daysAgo: 1 },
  ];

  for (const item of sampleUrls) {
    const result = mlEngine.analyzeUrl(item.url);
    const info = db
      .prepare(`
        INSERT INTO url_analyses (
          user_id, url, protocol, domain, subdomain, path, has_ip, url_length,
          subdomain_count, suspicious_chars_count, entropy, keywords_json,
          classification, confidence, risk_score, explanation_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
      `)
      .run(
        userId,
        item.url,
        result.meta.protocol,
        result.meta.domain,
        result.meta.subdomain,
        result.meta.path,
        result.meta.hasIpAddress ? 1 : 0,
        result.meta.urlLength,
        result.meta.subdomainCount,
        result.meta.suspiciousCharsCount,
        result.meta.entropy,
        JSON.stringify(result.meta.keywordsDetected),
        result.explanation.classification,
        result.explanation.confidence,
        result.explanation.riskScore,
        JSON.stringify(result.explanation),
        `-${item.daysAgo} days`
      );

    db.prepare(`
      INSERT INTO analysis_history (
        user_id, module_type, reference_id, target_summary, department, classification,
        risk_score, confidence, top_features_json, created_at
      ) VALUES (?, 'url', ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
    `).run(
      userId,
      Number(info.lastInsertRowid),
      item.url,
      item.department,
      result.explanation.classification,
      result.explanation.riskScore,
      result.explanation.confidence,
      JSON.stringify(result.explanation.topFeatures),
      `-${item.daysAgo} days`
    );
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
    const result = mlEngine.analyzeMessage(item.channel, item.message);
    const info = db
      .prepare(`
        INSERT INTO message_analyses (
          user_id, channel, message_preview, impersonation_flags_json,
          payment_flags_json, urgency_flags_json, offer_flags_json,
          classification, confidence, risk_score, explanation_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
      `)
      .run(
        userId,
        item.channel,
        item.message.slice(0, 240),
        JSON.stringify(result.impersonationFlags),
        JSON.stringify(result.paymentFlags),
        JSON.stringify(result.urgencyFlags),
        JSON.stringify(result.offerFlags),
        result.explanation.classification,
        result.explanation.confidence,
        result.explanation.riskScore,
        JSON.stringify(result.explanation),
        `-${item.daysAgo} days`
      );

    db.prepare(`
      INSERT INTO analysis_history (
        user_id, module_type, reference_id, target_summary, department, classification,
        risk_score, confidence, top_features_json, created_at
      ) VALUES (?, 'message', ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
    `).run(
      userId,
      Number(info.lastInsertRowid),
      `[${item.channel}] ${item.message.slice(0, 72)}...`,
      item.department,
      result.explanation.classification,
      result.explanation.riskScore,
      result.explanation.confidence,
      JSON.stringify(result.explanation.topFeatures),
      `-${item.daysAgo} days`
    );
  }
}
