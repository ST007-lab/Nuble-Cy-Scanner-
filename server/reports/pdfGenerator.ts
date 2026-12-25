import PDFDocument from 'pdfkit';
import { SCORING_FORMULA_DOCUMENTATION } from '../scanner/scoring.ts';
import type { GeminiExplanation, ScoreBreakdown } from '../types.ts';

export interface PdfReportData {
  scanId: string;
  hostname: string;
  targetUrl: string;
  verifiedAt: string | null;
  verificationMethod: string | null;
  assessmentDate: string;
  status: string;
  score: ScoreBreakdown | null;
  aiNotice: string | null;
  findings: Array<{
    check_id: string;
    module: string;
    title: string;
    category: string;
    status: string;
    severity: string;
    confidence: string;
    workflow_state: string;
    technical_description: string;
    evidence: Record<string, unknown>;
    affected_url: string;
    remediation_summary: string;
    ai_explanation: GeminiExplanation | null;
  }>;
}

const REQUIRED_DISCLAIMER =
  'This report reflects the security observations collected during the specified assessment. It does not guarantee that the website is free from vulnerabilities or future attacks.';

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#DC2626',
  HIGH: '#EA580C',
  MEDIUM: '#D97706',
  LOW: '#2563EB',
  INFORMATIONAL: '#64748B',
};

function drawShieldLogo(doc: PDFKit.PDFDocument, x: number, y: number, size: number): void {
  const s = size / 40;
  doc.save();
  doc.translate(x, y);
  doc.path(`M ${20 * s} ${2 * s} L ${36 * s} ${8 * s} L ${36 * s} ${20 * s} C ${36 * s} ${30 * s} ${28 * s} ${36 * s} ${20 * s} ${38 * s} C ${12 * s} ${36 * s} ${4 * s} ${30 * s} ${4 * s} ${20 * s} L ${4 * s} ${8 * s} Z`)
    .fillColor('#0F172A')
    .fillAndStroke('#0F172A', '#3B82F6');
  doc.lineWidth(1.8 * s);
  doc.path(`M ${12 * s} ${20 * s} L ${18 * s} ${26 * s} L ${28 * s} ${14 * s}`)
    .strokeColor('#60A5FA')
    .stroke();
  doc.restore();
}

export function generateSecurityReportPdf(data: PdfReportData): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: 'A4',
      margins: { top: 48, bottom: 52, left: 48, right: 48 },
      bufferPages: true,
      info: {
        Title: `NUBLE CY-SCANNER Security Report — ${data.hostname}`,
        Author: 'NUBLIX TECH — NUBLE CY-SCANNER',
        Subject: `Security Assessment for ${data.hostname}`,
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const pageWidth = doc.page.width;
    const contentWidth = pageWidth - 96;

    // Cover Band
    doc.rect(0, 0, pageWidth, 160).fill('#05070B');
    doc.rect(0, 156, pageWidth, 4).fill('#2563EB');

    drawShieldLogo(doc, 48, 38, 42);
    doc.fillColor('#FFFFFF').font('Helvetica-Bold').fontSize(22).text('NUBLE CY-SCANNER', 102, 40);
    doc.fillColor('#60A5FA').font('Helvetica').fontSize(10).text('NUBLIX TECH  ·  Your Website. Our Watch.', 102, 67);
    doc.fillColor('#94A3B8').font('Helvetica').fontSize(9.5).text(`Website Security Assessment Report`, 102, 85);

    doc.fillColor('#E2E8F0').font('Helvetica-Bold').fontSize(13).text(data.hostname, 48, 114);
    doc.fillColor('#94A3B8').font('Helvetica').fontSize(9).text(
      `Scan ID: ${data.scanId}   |   Assessment Date: ${new Date(data.assessmentDate).toUTCString()}   |   Status: ${data.status}`,
      48,
      133
    );

    doc.y = 184;

    // Authorized Scope & Executive Summary Grid
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(13).text('1. Executive Summary & Authorized Scope', 48, doc.y);
    doc.moveDown(0.5);

    const scoreVal = data.score?.overallScore ?? 'N/A';
    const coverageVal = data.score ? `${data.score.coveragePercent}% (${data.score.testedModules}/${data.score.totalModules} modules)` : 'N/A';

    const boxTop = doc.y;
    doc.roundedRect(48, boxTop, contentWidth, 82, 4).fillAndStroke('#F8FAFC', '#E2E8F0');

    // Score callout
    doc.fillColor('#1E293B').font('Helvetica').fontSize(8.5).text('SECURITY SCORE', 64, boxTop + 14);
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(28).text(`${scoreVal}`, 64, boxTop + 26);
    doc.fillColor('#64748B').font('Helvetica').fontSize(9).text('/ 100 indicator', 64, boxTop + 58);

    // Scope details
    doc.fillColor('#475569').font('Helvetica').fontSize(9);
    doc.text(`Target URL: ${data.targetUrl}`, 180, boxTop + 14, { width: 320 });
    doc.text(`Scan Coverage: ${coverageVal}`, 180, boxTop + 29, { width: 320 });
    doc.text(
      `Ownership Verification: ${data.verificationMethod || 'Verified'} (${data.verifiedAt ? new Date(data.verifiedAt).toISOString().slice(0, 10) : 'Recorded'})`,
      180,
      boxTop + 44,
      { width: 320 }
    );
    doc.text(
      `Total Checks Recorded: ${data.findings.length}   |   Actionable Issues: ${data.findings.filter((f) => f.status === 'FAIL' || f.status === 'WARNING').length}`,
      180,
      boxTop + 59,
      { width: 320 }
    );

    doc.y = boxTop + 98;

    // Severity breakdown bar
    if (data.score) {
      const counts = data.score.severityCounts;
      const items = [
        { label: 'CRITICAL', count: counts.CRITICAL, color: SEVERITY_COLORS.CRITICAL },
        { label: 'HIGH', count: counts.HIGH, color: SEVERITY_COLORS.HIGH },
        { label: 'MEDIUM', count: counts.MEDIUM, color: SEVERITY_COLORS.MEDIUM },
        { label: 'LOW', count: counts.LOW, color: SEVERITY_COLORS.LOW },
        { label: 'INFO', count: counts.INFORMATIONAL, color: SEVERITY_COLORS.INFORMATIONAL },
      ];
      const cellW = contentWidth / items.length;
      const rowY = doc.y;
      items.forEach((it, idx) => {
        const x = 48 + idx * cellW;
        doc.rect(x, rowY, cellW - 6, 38).fillAndStroke('#FFFFFF', '#E2E8F0');
        doc.rect(x, rowY, cellW - 6, 3).fill(it.color);
        doc.fillColor(it.color).font('Helvetica-Bold').fontSize(8).text(it.label, x + 8, rowY + 8);
        doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(14).text(String(it.count), x + 8, rowY + 20);
      });
      doc.y = rowY + 52;
    }

    // Scoring methodology
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(11).text('2. Scoring Methodology', 48, doc.y);
    doc.moveDown(0.3);
    doc.fillColor('#334155').font('Helvetica').fontSize(8.5).text(SCORING_FORMULA_DOCUMENTATION, 48, doc.y, {
      width: contentWidth,
      lineGap: 2,
    });
    doc.moveDown(0.8);

    if (data.aiNotice) {
      doc.roundedRect(48, doc.y, contentWidth, 30, 3).fillAndStroke('#FFFBEB', '#FCD34D');
      doc.fillColor('#92400E').font('Helvetica').fontSize(8).text(`AI Explanation Notice: ${data.aiNotice}`, 58, doc.y + 8, {
        width: contentWidth - 20,
      });
      doc.moveDown(1.8);
    }

    // Detailed Findings
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(13).text('3. Detailed Technical Findings', 48, doc.y);
    doc.moveDown(0.5);

    const sortedFindings = [...data.findings].sort((a, b) => {
      const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFORMATIONAL: 4 };
      const statusOrder: Record<string, number> = { FAIL: 0, WARNING: 1, ERROR: 2, NOT_TESTED: 3, PASS: 4 };
      const sDiff = (statusOrder[a.status] ?? 5) - (statusOrder[b.status] ?? 5);
      if (sDiff !== 0) return sDiff;
      return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
    });

    for (const f of sortedFindings) {
      if (doc.y > 680) doc.addPage();
      const sevColor = SEVERITY_COLORS[f.severity] || '#475569';

      doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(10).text(
        `[${f.check_id}] ${f.title}`,
        48,
        doc.y,
        { width: contentWidth }
      );
      doc.fillColor(sevColor).font('Helvetica-Bold').fontSize(8).text(
        `Severity: ${f.severity}   ·   Status: ${f.status}   ·   Module: ${f.module}   ·   Confidence: ${f.confidence}   ·   State: ${f.workflow_state}`,
        48,
        doc.y + 2,
        { width: contentWidth }
      );
      doc.moveDown(0.35);

      doc.fillColor('#334155').font('Helvetica').fontSize(8.5).text(`Affected URL: ${f.affected_url}`, 48, doc.y, {
        width: contentWidth,
      });
      doc.text(`Description: ${f.technical_description}`, 48, doc.y + 2, { width: contentWidth, lineGap: 1.5 });

      const evidenceStr = JSON.stringify(f.evidence).slice(0, 380);
      doc.fillColor('#475569').font('Courier').fontSize(7.3).text(`Evidence: ${evidenceStr}`, 48, doc.y + 3, {
        width: contentWidth,
      });

      if (f.ai_explanation) {
        doc.moveDown(0.3);
        doc.fillColor('#1E3A8A').font('Helvetica-Bold').fontSize(8.2).text('AI Explanation (Gemini):', 48, doc.y);
        doc.fillColor('#334155').font('Helvetica').fontSize(8.2).text(
          `${f.ai_explanation.simpleExplanation} ${f.ai_explanation.whyItMatters}`,
          48,
          doc.y + 1,
          { width: contentWidth, lineGap: 1.4 }
        );
        doc.text(`Impact: ${f.ai_explanation.potentialImpact}`, 48, doc.y + 2, { width: contentWidth });
        doc.text(`Recommended Fix: ${f.ai_explanation.recommendedRemediation}`, 48, doc.y + 2, { width: contentWidth });
        doc.text(`How to Verify: ${f.ai_explanation.verificationInstructions}`, 48, doc.y + 2, { width: contentWidth });
      } else {
        doc.moveDown(0.2);
        doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(8.2).text('Remediation:', 48, doc.y, { continued: true });
        doc.fillColor('#334155').font('Helvetica').fontSize(8.2).text(` ${f.remediation_summary}`, { width: contentWidth });
      }

      doc.moveDown(0.4);
      doc.moveTo(48, doc.y).lineTo(pageWidth - 48, doc.y).strokeColor('#E2E8F0').lineWidth(0.6).stroke();
      doc.moveDown(0.5);
    }

    // Assessment Limitations & Required Disclaimer
    if (doc.y > 670) doc.addPage();
    doc.moveDown(0.4);
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(11).text('4. Assessment Limitations & Disclaimer', 48, doc.y);
    doc.moveDown(0.3);
    doc.fillColor('#475569').font('Helvetica').fontSize(8.5).text(
      'This assessment performs non-destructive HTTP, TLS, DNS, and configuration checks exclusively against verified, authorized domains. It does not execute brute-force attacks, denial-of-service probes, authenticated application testing, or active exploitation. Untested and errored modules are explicitly excluded from PASS status.',
      48,
      doc.y,
      { width: contentWidth, lineGap: 2 }
    );
    doc.moveDown(0.5);

    const discY = doc.y;
    doc.roundedRect(48, discY, contentWidth, 44, 4).fillAndStroke('#F1F5F9', '#CBD5E1');
    doc.fillColor('#0F172A').font('Helvetica-Bold').fontSize(8.5).text(REQUIRED_DISCLAIMER, 58, discY + 12, {
      width: contentWidth - 20,
      align: 'left',
      lineGap: 2,
    });

    // Footers on every page
    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i);
      doc.fillColor('#94A3B8').font('Helvetica').fontSize(7.5).text(
        `NUBLE CY-SCANNER  ·  A product by NUBLIX TECH  ·  Page ${i + 1} of ${range.count}`,
        48,
        doc.page.height - 32,
        { width: contentWidth, align: 'center' }
      );
    }

    doc.end();
  });
}
