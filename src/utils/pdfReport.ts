import { jsPDF } from 'jspdf';
import type {
  ExplainableReport,
  HistoryRecord,
  SecurityReportRecord,
  UserProfile,
} from '../types/phishnet';

export function downloadIndividualScanPdf(params: {
  moduleLabel: string;
  target: string;
  explanation: ExplainableReport;
  timestamp: string;
  analyst?: UserProfile | null;
  extraNotes?: Array<{ label: string; value: string }>;
}): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  let y = 48;

  // Header band
  doc.setFillColor(13, 20, 36);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(241, 245, 249);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('PHISHNET AI — Threat Analysis Report', 40, 38);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text(`Module: ${params.moduleLabel}   |   Generated: ${new Date(params.timestamp).toLocaleString()}`, 40, 60);
  if (params.analyst) {
    doc.text(`Analyst: ${params.analyst.fullName} (${params.analyst.organization})`, 40, 74);
  }

  y = 116;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Analyzed Target', 40, y);
  y += 16;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  const targetLines = doc.splitTextToSize(params.target, pageWidth - 80);
  doc.text(targetLines, 40, y);
  y += targetLines.length * 14 + 14;

  // Classification Summary Box
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(40, y, pageWidth - 80, 56, 4, 4, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text(`Classification: ${params.explanation.classification}`, 54, y + 22);
  doc.text(`Risk Score: ${params.explanation.riskScore} / 100`, 260, y + 22);
  doc.text(`Confidence: ${params.explanation.confidence}%`, 420, y + 22);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(71, 85, 105);
  doc.text(`Model Ensemble: ${params.explanation.modelEnsemble}`, 54, y + 42);
  y += 78;

  // Explanation Summary
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Explainable AI Assessment', 40, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  const summaryLines = doc.splitTextToSize(params.explanation.summary, pageWidth - 80);
  doc.text(summaryLines, 40, y);
  y += summaryLines.length * 14 + 14;

  // Top Feature Attributions
  if (params.explanation.topFeatures.length > 0) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('Key Predictive Features', 40, y);
    y += 18;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    for (const feat of params.explanation.topFeatures) {
      if (y > 750) {
        doc.addPage();
        y = 48;
      }
      const sign = feat.contribution >= 0 ? '+' : '';
      doc.text(`- ${feat.label} (${feat.value}): ${sign}${feat.contribution} risk impact`, 48, y);
      y += 15;
    }
    y += 10;
  }

  // Extra metadata
  if (params.extraNotes && params.extraNotes.length > 0) {
    if (y > 720) {
      doc.addPage();
      y = 48;
    }
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('Technical Metadata', 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    for (const item of params.extraNotes) {
      const lines = doc.splitTextToSize(`${item.label}: ${item.value}`, pageWidth - 88);
      doc.text(lines, 48, y);
      y += lines.length * 13 + 4;
    }
    y += 8;
  }

  // Recommendations
  if (y > 700) {
    doc.addPage();
    y = 48;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Recommended Security Actions', 40, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  params.explanation.recommendations.forEach((rec, idx) => {
    const lines = doc.splitTextToSize(`${idx + 1}. ${rec}`, pageWidth - 88);
    doc.text(lines, 48, y);
    y += lines.length * 14 + 4;
  });

  // Disclaimer footer
  y += 14;
  doc.setFontSize(8.5);
  doc.setTextColor(100, 116, 139);
  const discLines = doc.splitTextToSize(
    `Note: ${params.explanation.disclaimer} | PHISHNET AI by Eman Fatima, Isha Khalid, Irha Shoukat.`,
    pageWidth - 80
  );
  doc.text(discLines, 40, Math.min(790, y));

  const safeSlug = params.moduleLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  doc.save(`phishnet-${safeSlug}-report.pdf`);
}

export function downloadAggregateSecurityPdf(params: {
  report: SecurityReportRecord;
  records: HistoryRecord[];
  analyst?: UserProfile | null;
}): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  let y = 48;

  doc.setFillColor(13, 20, 36);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(241, 245, 249);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('PHISHNET AI — Security Audit Summary', 40, 38);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text(`${params.report.title}   |   Window: ${params.report.dateFrom} to ${params.report.dateTo}`, 40, 60);
  if (params.analyst) {
    doc.text(`Prepared for: ${params.analyst.fullName} — ${params.analyst.organization}`, 40, 74);
  }

  y = 118;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Aggregate Threat Statistics', 40, y);
  y += 18;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.text(`Total Artifacts Analyzed: ${params.report.totalScanned}`, 48, y);
  doc.text(`Likely Phishing: ${params.report.phishingCount}`, 260, y);
  y += 18;
  doc.text(`Suspicious Warnings: ${params.report.suspiciousCount}`, 48, y);
  doc.text(`Likely Safe: ${params.report.safeCount}`, 260, y);
  y += 18;
  doc.text(`Mean Risk Score: ${params.report.averageRiskScore} / 100`, 48, y);
  y += 28;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Analyzed Records Breakdown', 40, y);
  y += 18;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  for (const rec of params.records.slice(0, 32)) {
    if (y > 770) {
      doc.addPage();
      y = 48;
    }
    const line = `[${rec.moduleType.toUpperCase()}] ${rec.classification} (${rec.riskScore}/100) — ${rec.targetSummary.slice(0, 68)}`;
    doc.text(line, 40, y);
    y += 15;
  }

  doc.setFontSize(8.5);
  doc.setTextColor(100, 116, 139);
  doc.text('PHISHNET AI — Developed by Eman Fatima, Isha Khalid, Irha Shoukat', 40, 810);

  doc.save(`phishnet-security-audit-${params.report.id}.pdf`);
}
