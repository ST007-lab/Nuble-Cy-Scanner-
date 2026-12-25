import os from 'node:os';
import { Router } from 'express';
import { z } from 'zod';
import { cryptoRandomId, getDb, writeAuditLog } from '../db/sqlite.ts';
import { requireAdmin, requireAuth, type AuthedRequest } from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';

export const dashboardRouter = Router();
export const adminRouter = Router();
export const abuseRouter = Router();

// GET /api/dashboard/overview
dashboardRouter.get('/overview', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const userId = req.user!.id;

  const domainCounts = db
    .prepare(
      `SELECT
         COUNT(*) as total,
         SUM(CASE WHEN status = 'VERIFIED' THEN 1 ELSE 0 END) as verified
       FROM domains WHERE user_id = ?`
    )
    .get(userId) as { total: number; verified: number };

  const scans = db
    .prepare(`SELECT * FROM scan_jobs WHERE user_id = ? ORDER BY created_at DESC LIMIT 30`)
    .all(userId);

  const latestScan = scans[0] || null;
  const completedScans = scans.filter(
    (s) => s.status === 'COMPLETED' || s.status === 'COMPLETED_PARTIAL'
  );
  const latestCompleted = completedScans[0] || latestScan;

  const latestFindingsRows = latestCompleted
    ? db
        .prepare(`SELECT * FROM security_findings WHERE scan_id = ? ORDER BY detected_at ASC`)
        .all(String(latestCompleted.id))
    : [];

  const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFORMATIONAL: 0 };
  for (const r of latestFindingsRows) {
    const status = String(r.status);
    if (status === 'FAIL' || status === 'WARNING') {
      const sev = String(r.severity) as keyof typeof sevCounts;
      if (sev in sevCounts) sevCounts[sev] += 1;
    }
  }

  const allUserFindingsCount = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM security_findings f
       JOIN scan_jobs s ON s.id = f.scan_id
       WHERE s.user_id = ? AND f.status IN ('FAIL', 'WARNING')`
    )
    .get(userId) as { cnt: number };

  res.json({
    metrics: {
      totalDomains: Number(domainCounts?.total || 0),
      verifiedDomains: Number(domainCounts?.verified || 0),
      totalScans: scans.length,
      latestScore:
        latestCompleted && latestCompleted.security_score !== null
          ? Number(latestCompleted.security_score)
          : null,
      latestCoverage:
        latestCompleted && latestCompleted.coverage_percent !== null
          ? Number(latestCompleted.coverage_percent)
          : null,
      latestScanDate: latestCompleted ? String(latestCompleted.completed_at || latestCompleted.created_at) : null,
      latestHostname: latestCompleted ? String(latestCompleted.hostname) : null,
      latestScanId: latestCompleted ? String(latestCompleted.id) : null,
      totalOpenFindings: Number(allUserFindingsCount?.cnt || 0),
      severityBreakdown: sevCounts,
    },
    historySeries: completedScans
      .slice(0, 12)
      .reverse()
      .map((s) => ({
        id: String(s.id),
        date: String(s.completed_at || s.created_at).slice(0, 10),
        hostname: String(s.hostname),
        score: s.security_score !== null ? Number(s.security_score) : 0,
        coverage: s.coverage_percent !== null ? Number(s.coverage_percent) : 0,
      })),
    latestFindings: latestFindingsRows.map((r) => ({
      id: String(r.id),
      scanId: String(r.scan_id),
      domainId: String(r.domain_id),
      fingerprint: String(r.fingerprint),
      checkId: String(r.check_id),
      module: String(r.module),
      title: String(r.title),
      category: String(r.category),
      status: String(r.status),
      severity: String(r.severity),
      confidence: String(r.confidence),
      workflowState: String(r.workflow_state),
      technicalDescription: String(r.technical_description),
      evidence: JSON.parse(String(r.evidence_json || '{}')),
      affectedUrl: String(r.affected_url),
      remediationSummary: String(r.remediation_summary),
      aiExplanation: r.ai_explanation_json ? JSON.parse(String(r.ai_explanation_json)) : null,
      detectedAt: String(r.detected_at),
      updatedAt: String(r.updated_at),
    })),
  });
});

// Protected Administrator Console (server-side RBAC enforced)
adminRouter.use(requireAdmin);

adminRouter.get('/overview', (_req, res) => {
  const db = getDb();

  const users = db
    .prepare(`SELECT id, email, full_name, role, is_active, created_at, last_login_at FROM users ORDER BY created_at DESC LIMIT 100`)
    .all();

  const domains = db
    .prepare(
      `SELECT d.id, d.hostname, d.status, d.verification_method, d.verified_at, d.created_at, u.email as owner_email
       FROM domains d JOIN users u ON u.id = d.user_id
       ORDER BY d.updated_at DESC LIMIT 100`
    )
    .all();

  const scans = db
    .prepare(
      `SELECT s.id, s.hostname, s.status, s.security_score, s.coverage_percent, s.ai_status, s.error_message, s.created_at, s.completed_at, u.email as owner_email
       FROM scan_jobs s JOIN users u ON u.id = s.user_id
       ORDER BY s.created_at DESC LIMIT 100`
    )
    .all();

  const failedScans = scans.filter((s) => s.status === 'FAILED');

  const moduleHealth = db
    .prepare(
      `SELECT module_name,
              COUNT(*) as total_runs,
              SUM(CASE WHEN status = 'ERROR' THEN 1 ELSE 0 END) as error_runs,
              ROUND(AVG(duration_ms), 1) as avg_duration_ms
       FROM scan_results
       GROUP BY module_name
       ORDER BY module_name ASC`
    )
    .all();

  const apiUsage = db
    .prepare(
      `SELECT service, COUNT(*) as calls,
              SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as errors,
              ROUND(AVG(duration_ms), 1) as avg_latency_ms
       FROM api_usage_logs
       GROUP BY service`
    )
    .all();

  const abuseReports = db
    .prepare(`SELECT * FROM abuse_reports ORDER BY created_at DESC LIMIT 50`)
    .all();

  const auditLogs = db
    .prepare(
      `SELECT a.*, u.email as actor_email
       FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
       ORDER BY a.created_at DESC LIMIT 100`
    )
    .all();

  const mem = process.memoryUsage();
  res.json({
    summary: {
      totalUsers: users.length,
      verifiedDomains: domains.filter((d) => d.status === 'VERIFIED').length,
      totalDomains: domains.length,
      totalScans: scans.length,
      failedScans: failedScans.length,
      openAbuseReports: abuseReports.filter((r) => r.status === 'OPEN').length,
    },
    users,
    domains,
    scans,
    failedScans,
    moduleHealth,
    apiUsage,
    abuseReports,
    auditLogs: auditLogs.map((l) => ({
      id: String(l.id),
      action: String(l.action),
      resourceType: String(l.resource_type),
      resourceId: l.resource_id ? String(l.resource_id) : null,
      actorEmail: l.actor_email ? String(l.actor_email) : null,
      ipAddress: l.ip_address ? String(l.ip_address) : null,
      details: JSON.parse(String(l.details_json || '{}')),
      createdAt: String(l.created_at),
    })),
    resources: {
      nodeVersion: process.version,
      uptimeSeconds: Math.floor(process.uptime()),
      rssMb: Math.round(mem.rss / 1024 / 1024),
      heapUsedMb: Math.round(mem.heapUsed / 1024 / 1024),
      totalSystemMemMb: Math.round(os.totalmem() / 1024 / 1024),
      freeSystemMemMb: Math.round(os.freemem() / 1024 / 1024),
      loadAverage: os.loadavg(),
    },
  });
});

adminRouter.patch('/abuse-reports/:id', (req: AuthedRequest, res) => {
  const schema = z.object({
    status: z.enum(['OPEN', 'REVIEWING', 'RESOLVED', 'DISMISSED']),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid status value.' });
    return;
  }
  const db = getDb();
  db.prepare(`UPDATE abuse_reports SET status = ? WHERE id = ?`).run(parsed.data.status, req.params.id);
  writeAuditLog({
    userId: req.user!.id,
    action: 'ABUSE_REPORT_UPDATED',
    resourceType: 'ABUSE_REPORT',
    resourceId: req.params.id,
    ipAddress: req.ip || null,
    details: { status: parsed.data.status },
  });
  res.json({ ok: true });
});

// Public abuse reporting route (rate-limited)
const abuseLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 5,
  keyPrefix: 'abuse_report',
});

abuseRouter.post('/', abuseLimiter, (req, res) => {
  const schema = z.object({
    reporterEmail: z.string().email().max(180).optional().or(z.literal('')),
    targetDomain: z.string().min(3).max(253),
    description: z.string().min(10).max(1500),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please provide the target domain and a clear description (min 10 characters).' });
    return;
  }
  const db = getDb();
  const id = cryptoRandomId('ab');
  db.prepare(
    `INSERT INTO abuse_reports (id, reporter_email, target_domain, description, status, created_at)
     VALUES (?, ?, ?, ?, 'OPEN', ?)`
  ).run(id, parsed.data.reporterEmail || null, parsed.data.targetDomain.trim(), parsed.data.description.trim(), new Date().toISOString());

  res.status(201).json({ id, ok: true });
});
