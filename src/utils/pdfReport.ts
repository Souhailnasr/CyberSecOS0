import { jsPDF } from 'jspdf';
import type { AssetRecord, ReportRecord, VulnerabilityRecord } from '../types/cybersecos.ts';

export function exportSecurityReportPdf(
  report: ReportRecord,
  assets: AssetRecord[],
  vulnerabilities: VulnerabilityRecord[],
) {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 44;
  const maxWidth = pageWidth - margin * 2;
  let y = 52;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 54) {
      doc.addPage();
      y = 52;
    }
  };

  // Header Bar
  doc.setFillColor(11, 18, 34);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(6, 182, 212);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text('CYBERSECOS SECURITY ASSESSMENT REPORT', margin, 32);

  doc.setTextColor(248, 250, 252);
  doc.setFontSize(17);
  const titleLines = doc.splitTextToSize(report.title, maxWidth);
  doc.text(titleLines[0] || report.title, margin, 56);

  doc.setTextColor(148, 163, 184);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.text(
    `Generated: ${new Date(report.createdAt).toUTCString()}   |   Report ID: #${report.id}`,
    margin,
    74,
  );

  y = 114;

  // Posture Summary Metrics Row
  doc.setFillColor(241, 245, 249);
  doc.rect(margin, y, maxWidth, 54, 'F');
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text(`Security Score: ${report.securityScore}/100`, margin + 14, y + 22);
  doc.text(`Total Findings: ${report.totalFindings}`, margin + 175, y + 22);
  doc.text(`Critical: ${report.criticalCount}`, margin + 305, y + 22);
  doc.text(`High: ${report.highCount}`, margin + 395, y + 22);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(71, 85, 105);
  const scopeText = doc.splitTextToSize(`Scope: ${report.scopeSummary}`, maxWidth - 28);
  doc.text(scopeText[0] || report.scopeSummary, margin + 14, y + 40);

  y += 78;

  // Executive Summary
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('1. Executive Summary', margin, y);
  y += 18;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(51, 65, 85);
  const summaryLines = doc.splitTextToSize(report.executiveSummary, maxWidth);
  for (const line of summaryLines) {
    ensureSpace(16);
    doc.text(line, margin, y);
    y += 14;
  }

  y += 14;

  // Authorized Scope Inventory
  ensureSpace(48);
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('2. Authorized Target Scope', margin, y);
  y += 18;

  const authorizedAssets = assets.filter((a) => a.authorized);
  if (authorizedAssets.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.text('No authorized targets recorded.', margin, y);
    y += 18;
  } else {
    for (const asset of authorizedAssets) {
      ensureSpace(32);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text(`${asset.name} (${asset.targetValue})`, margin, y);
      y += 13;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(71, 85, 105);
      doc.text(
        `Ref: ${asset.authorizationRef} | Valid: ${asset.validFrom} to ${asset.validUntil} | Scope: ${asset.scopeInclude}`,
        margin + 8,
        y,
      );
      y += 16;
    }
  }

  y += 10;

  // Technical Findings
  ensureSpace(48);
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('3. Technical Findings & Remediation Guidance', margin, y);
  y += 20;

  const sortedFindings = [...vulnerabilities].sort((a, b) => {
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (rank[a.severity] ?? 5) - (rank[b.severity] ?? 5);
  });

  if (sortedFindings.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.text('No security findings recorded.', margin, y);
  } else {
    for (const finding of sortedFindings) {
      ensureSpace(92);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(15, 23, 42);
      const heading = `[${finding.severity.toUpperCase()}] #${finding.id} ${finding.title}`;
      const headLines = doc.splitTextToSize(heading, maxWidth);
      for (const hl of headLines) {
        ensureSpace(14);
        doc.text(hl, margin, y);
        y += 13;
      }

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(71, 85, 105);
      doc.text(
        `Source: ${finding.scannerSource} | CVSS: ${finding.cvssScore} | ${finding.cweId} | Status: ${finding.status} | Component: ${finding.affectedComponent}`,
        margin,
        y,
      );
      y += 13;

      doc.setTextColor(30, 41, 59);
      const evLines = doc.splitTextToSize(`Evidence: ${finding.evidence}`, maxWidth - 8);
      for (const el of evLines) {
        ensureSpace(12);
        doc.text(el, margin + 8, y);
        y += 11.5;
      }

      const remLines = doc.splitTextToSize(`Remediation: ${finding.remediation}`, maxWidth - 8);
      for (const rl of remLines) {
        ensureSpace(12);
        doc.text(rl, margin + 8, y);
        y += 11.5;
      }

      y += 10;
      doc.setDrawColor(226, 232, 240);
      doc.line(margin, y, pageWidth - margin, y);
      y += 14;
    }
  }

  const filename = `CyberSecOS-Report-${report.id}.pdf`;
  doc.save(filename);
}
