import { Router } from 'express';
import { z } from 'zod';
import { cryptoRandomId, getDb, writeAuditLog } from '../db/sqlite.ts';
import { generateSecurityReportPdf } from '../reports/pdfGenerator.ts';
import { cancelScanJob, createInitialStages, startScanJobInBackground } from '../scanner/orchestrator.ts';
import { requireAuth, type AuthedRequest } from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { validateTargetUrl } from '../security/ssrf.ts';

export const scanRouter = Router();

const scanStartLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 6,
  keyPrefix: 'scan_start',
  message: 'Maximum scan launch rate reached. Please wait before starting another scan.',
});

const startScanSchema = z.object({
  url: z.string().min(3).max(500).optional(),
  domainId: z.string().optional(),
  dkimSelector: z
    .string()
    .max(63)
    .regex(/^[a-z0-9._-]*$/i, 'Invalid DKIM selector format.')
    .optional(),
});

const updateFindingSchema = z.object({
  workflowState: z.enum([
    'OPEN',
    'ACKNOWLEDGED',
    'RESOLVED_AWAITING_VERIFICATION',
    'REOPENED',
    'NEEDS_MANUAL_REVIEW',
  ]),
  note: z.string().max(500).optional(),
});

function serializeScan(row: Record<string, unknown>) {
  return {
    id: String(row.id),
    domainId: String(row.domain_id),
    targetUrl: String(row.target_url),
    hostname: String(row.hostname),
    status: String(row.status),
    currentStage: String(row.current_stage),
    stages: JSON.parse(String(row.stages_json || '[]')),
    securityScore: row.security_score !== null && row.security_score !== undefined ? Number(row.security_score) : null,
    scoreBreakdown: row.score_breakdown_json ? JSON.parse(String(row.score_breakdown_json)) : null,
    coveragePercent:
      row.coverage_percent !== null && row.coverage_percent !== undefined ? Number(row.coverage_percent) : null,
    findingsSummary: row.findings_summary_json ? JSON.parse(String(row.findings_summary_json)) : null,
    aiStatus: String(row.ai_status || 'PENDING'),
    aiNotice: row.ai_notice ? String(row.ai_notice) : null,
    errorMessage: row.error_message ? String(row.error_message) : null,
    dkimSelector: row.dkim_selector ? String(row.dkim_selector) : null,
    startedAt: row.started_at ? String(row.started_at) : null,
    completedAt: row.completed_at ? String(row.completed_at) : null,
    createdAt: String(row.created_at),
  };
}

function serializeFinding(row: Record<string, unknown>) {
  return {
    id: String(row.id),
    scanId: String(row.scan_id),
    domainId: String(row.domain_id),
    fingerprint: String(row.fingerprint),
    checkId: String(row.check_id),
    module: String(row.module),
    title: String(row.title),
    category: String(row.category),
    status: String(row.status),
    severity: String(row.severity),
    confidence: String(row.confidence),
    workflowState: String(row.workflow_state),
    technicalDescription: String(row.technical_description),
    evidence: JSON.parse(String(row.evidence_json || '{}')),
    affectedUrl: String(row.affected_url),
    remediationSummary: String(row.remediation_summary),
    aiExplanation: row.ai_explanation_json ? JSON.parse(String(row.ai_explanation_json)) : null,
    detectedAt: String(row.detected_at),
    updatedAt: String(row.updated_at),
  };
}

// GET /api/scans/history (must be defined BEFORE /:id)
scanRouter.get('/history', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const domainId = typeof req.query.domainId === 'string' ? req.query.domainId : undefined;
  const rows = domainId
    ? db
        .prepare(`SELECT * FROM scan_jobs WHERE user_id = ? AND domain_id = ? ORDER BY created_at DESC LIMIT 100`)
        .all(req.user!.id, domainId)
    : db
        .prepare(`SELECT * FROM scan_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT 100`)
        .all(req.user!.id);

  res.json({ scans: rows.map(serializeScan) });
});

// GET /api/scans/compare?baseScanId=...&compareScanId=...
scanRouter.get('/compare', requireAuth, (req: AuthedRequest, res) => {
  const baseScanId = String(req.query.baseScanId || '');
  const compareScanId = String(req.query.compareScanId || '');
  if (!baseScanId || !compareScanId) {
    res.status(400).json({ error: 'Both baseScanId and compareScanId are required.' });
    return;
  }

  const db = getDb();
  const base = db
    .prepare(`SELECT * FROM scan_jobs WHERE id = ? AND user_id = ?`)
    .get(baseScanId, req.user!.id) as Record<string, unknown> | undefined;
  const target = db
    .prepare(`SELECT * FROM scan_jobs WHERE id = ? AND user_id = ?`)
    .get(compareScanId, req.user!.id) as Record<string, unknown> | undefined;

  if (!base || !target) {
    res.status(404).json({ error: 'One or both scans could not be found.' });
    return;
  }

  const baseFindings = db
    .prepare(`SELECT * FROM security_findings WHERE scan_id = ?`)
    .all(baseScanId)
    .map(serializeFinding);
  const targetFindings = db
    .prepare(`SELECT * FROM security_findings WHERE scan_id = ?`)
    .all(compareScanId)
    .map(serializeFinding);

  const isActionable = (s: string) => s === 'FAIL' || s === 'WARNING';
  const baseActive = new Map(baseFindings.filter((f) => isActionable(f.status)).map((f) => [f.fingerprint, f]));
  const targetActive = new Map(targetFindings.filter((f) => isActionable(f.status)).map((f) => [f.fingerprint, f]));

  const newFindings = [...targetActive.values()].filter((f) => !baseActive.has(f.fingerprint));
  const resolvedFindings = [...baseActive.values()].filter((f) => !targetActive.has(f.fingerprint));
  const reopenedFindings = [...targetActive.values()].filter((f) => f.workflowState === 'REOPENED');

  const baseScore = base.security_score !== null ? Number(base.security_score) : null;
  const targetScore = target.security_score !== null ? Number(target.security_score) : null;

  res.json({
    baseScan: serializeScan(base),
    compareScan: serializeScan(target),
    scoreDelta: baseScore !== null && targetScore !== null ? targetScore - baseScore : null,
    newFindings,
    resolvedFindings,
    reopenedFindings,
  });
});

// POST /api/scans — launch a real background security assessment on a VERIFIED domain
scanRouter.post('/', requireAuth, scanStartLimiter, (req: AuthedRequest, res) => {
  const parsed = startScanSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid scan request.' });
    return;
  }

  const db = getDb();
  let domainRow: Record<string, unknown> | undefined;
  let targetUrl = '';

  if (parsed.data.domainId) {
    domainRow = db
      .prepare(`SELECT * FROM domains WHERE id = ? AND user_id = ?`)
      .get(parsed.data.domainId, req.user!.id);
    if (domainRow) targetUrl = String(domainRow.canonical_url);
  } else if (parsed.data.url) {
    const check = validateTargetUrl(parsed.data.url);
    if (!check.valid || !check.hostname || !check.normalizedUrl) {
      res.status(400).json({ error: check.error || 'Target URL rejected by security policy.' });
      return;
    }
    targetUrl = check.normalizedUrl;
    domainRow = db
      .prepare(`SELECT * FROM domains WHERE user_id = ? AND hostname = ?`)
      .get(req.user!.id, check.hostname);
  }

  if (!domainRow) {
    res.status(403).json({
      error: 'Domain ownership must be verified before scanning. Click "Verify Domain" to complete DNS TXT or file verification.',
    });
    return;
  }

  if (String(domainRow.status) !== 'VERIFIED') {
    res.status(403).json({
      error: `Domain "${String(domainRow.hostname)}" is not yet verified (status: ${String(domainRow.status)}). Complete ownership verification before launching a scan.`,
    });
    return;
  }

  const scanId = cryptoRandomId('scn');
  const now = new Date().toISOString();
  const initialStages = createInitialStages();

  db.prepare(
    `INSERT INTO scan_jobs (
      id, user_id, domain_id, target_url, hostname, status, current_stage,
      stages_json, ai_status, dkim_selector, created_at
    ) VALUES (?, ?, ?, ?, ?, 'QUEUED', 'URL_VALIDATION', ?, 'PENDING', ?, ?)`
  ).run(
    scanId,
    req.user!.id,
    String(domainRow.id),
    targetUrl,
    String(domainRow.hostname),
    JSON.stringify(initialStages),
    parsed.data.dkimSelector?.trim() || null,
    now
  );

  writeAuditLog({
    userId: req.user!.id,
    action: 'SCAN_STARTED',
    resourceType: 'SCAN',
    resourceId: scanId,
    ipAddress: req.ip || null,
    details: { hostname: String(domainRow.hostname), targetUrl },
  });

  startScanJobInBackground({
    scanId,
    userId: req.user!.id,
    domainId: String(domainRow.id),
    targetUrl,
    hostname: String(domainRow.hostname),
    dkimSelector: parsed.data.dkimSelector?.trim() || undefined,
  });

  const created = db.prepare(`SELECT * FROM scan_jobs WHERE id = ?`).get(scanId)!;
  res.status(202).json({ scan: serializeScan(created) });
});

scanRouter.get('/:id', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const row = db
    .prepare(`SELECT * FROM scan_jobs WHERE id = ? AND user_id = ?`)
    .get(req.params.id, req.user!.id);
  if (!row) {
    res.status(404).json({ error: 'Scan job not found.' });
    return;
  }
  const modules = db
    .prepare(`SELECT module_name, status, duration_ms, checks_run, summary, executed_at FROM scan_results WHERE scan_id = ? ORDER BY executed_at ASC`)
    .all(req.params.id);

  res.json({
    scan: serializeScan(row),
    modules: modules.map((m) => ({
      moduleName: String(m.module_name),
      status: String(m.status),
      durationMs: Number(m.duration_ms),
      checksRun: Number(m.checks_run),
      summary: String(m.summary),
      executedAt: String(m.executed_at),
    })),
  });
});

scanRouter.post('/:id/cancel', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const row = db
    .prepare(`SELECT id, status FROM scan_jobs WHERE id = ? AND user_id = ?`)
    .get(req.params.id, req.user!.id) as { id: string; status: string } | undefined;

  if (!row) {
    res.status(404).json({ error: 'Scan job not found.' });
    return;
  }

  const cancelled = cancelScanJob(row.id);
  if (row.status === 'QUEUED' || row.status === 'RUNNING') {
    db.prepare(`UPDATE scan_jobs SET status = 'CANCELLED', completed_at = ?, error_message = 'Cancelled by user.' WHERE id = ?`)
      .run(new Date().toISOString(), row.id);
  }
  writeAuditLog({
    userId: req.user!.id,
    action: 'SCAN_CANCELLED',
    resourceType: 'SCAN',
    resourceId: row.id,
    ipAddress: req.ip || null,
  });

  res.json({ cancelled: true, activeControllerFound: cancelled });
});

scanRouter.get('/:id/findings', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const scan = db
    .prepare(`SELECT id FROM scan_jobs WHERE id = ? AND user_id = ?`)
    .get(req.params.id, req.user!.id);
  if (!scan) {
    res.status(404).json({ error: 'Scan job not found.' });
    return;
  }

  const rows = db
    .prepare(`SELECT * FROM security_findings WHERE scan_id = ? ORDER BY detected_at ASC`)
    .all(req.params.id);
  res.json({ findings: rows.map(serializeFinding) });
});

// Update finding workflow state (Note: RESOLVED_VERIFIED can ONLY be set by a subsequent real verification scan!)
scanRouter.patch('/findings/:findingId/status', requireAuth, (req: AuthedRequest, res) => {
  const parsed = updateFindingSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid workflow state.' });
    return;
  }

  const db = getDb();
  const row = db
    .prepare(
      `SELECT f.*, s.user_id FROM security_findings f
       JOIN scan_jobs s ON s.id = f.scan_id
       WHERE f.id = ? AND s.user_id = ?`
    )
    .get(req.params.findingId, req.user!.id) as Record<string, unknown> | undefined;

  if (!row) {
    res.status(404).json({ error: 'Finding not found.' });
    return;
  }

  const prevState = String(row.workflow_state);
  const now = new Date().toISOString();
  db.prepare(`UPDATE security_findings SET workflow_state = ?, updated_at = ? WHERE id = ?`).run(
    parsed.data.workflowState,
    now,
    req.params.findingId
  );

  db.prepare(
    `INSERT INTO finding_history (id, finding_id, changed_by, previous_state, new_state, note, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    cryptoRandomId('fh'),
    req.params.findingId,
    req.user!.id,
    prevState,
    parsed.data.workflowState,
    parsed.data.note || null,
    now
  );

  const updated = db.prepare(`SELECT * FROM security_findings WHERE id = ?`).get(req.params.findingId)!;
  res.json({ finding: serializeFinding(updated) });
});

// GET /api/scans/:id/report — streams downloadable server-generated PDF security report
scanRouter.get('/:id/report', requireAuth, async (req: AuthedRequest, res) => {
  const db = getDb();
  const scanRow = db
    .prepare(
      `SELECT s.*, d.verified_at, d.verification_method FROM scan_jobs s
       JOIN domains d ON d.id = s.domain_id
       WHERE s.id = ? AND s.user_id = ?`
    )
    .get(req.params.id, req.user!.id) as Record<string, unknown> | undefined;

  if (!scanRow) {
    res.status(404).json({ error: 'Scan report not found.' });
    return;
  }

  const findingRows = db
    .prepare(`SELECT * FROM security_findings WHERE scan_id = ?`)
    .all(req.params.id);

  try {
    const pdfBuffer = await generateSecurityReportPdf({
      scanId: String(scanRow.id),
      hostname: String(scanRow.hostname),
      targetUrl: String(scanRow.target_url),
      verifiedAt: scanRow.verified_at ? String(scanRow.verified_at) : null,
      verificationMethod: scanRow.verification_method ? String(scanRow.verification_method) : null,
      assessmentDate: String(scanRow.completed_at || scanRow.created_at),
      status: String(scanRow.status),
      score: scanRow.score_breakdown_json ? JSON.parse(String(scanRow.score_breakdown_json)) : null,
      aiNotice: scanRow.ai_notice ? String(scanRow.ai_notice) : null,
      findings: findingRows.map((r) => ({
        check_id: String(r.check_id),
        module: String(r.module),
        title: String(r.title),
        category: String(r.category),
        status: String(r.status),
        severity: String(r.severity),
        confidence: String(r.confidence),
        workflow_state: String(r.workflow_state),
        technical_description: String(r.technical_description),
        evidence: JSON.parse(String(r.evidence_json || '{}')),
        affected_url: String(r.affected_url),
        remediation_summary: String(r.remediation_summary),
        ai_explanation: r.ai_explanation_json ? JSON.parse(String(r.ai_explanation_json)) : null,
      })),
    });

    const safeHost = String(scanRow.hostname).replace(/[^a-z0-9.-]/gi, '_');
    const filename = `nuble-cy-scanner-${safeHost}-${String(scanRow.id).slice(0, 10)}.pdf`;

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Length', String(pdfBuffer.length));
    res.send(pdfBuffer);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'PDF generation failed.' });
  }
});
