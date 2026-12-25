import crypto from 'node:crypto';
import { generateFindingExplanations } from '../ai/geminiExplainer.ts';
import { config } from '../config.ts';
import { cryptoRandomId, getDb, writeAuditLog } from '../db/sqlite.ts';
import { generateSecurityReportPdf } from '../reports/pdfGenerator.ts';
import { safeHttpRequest } from '../security/httpClient.ts';
import { resolveAndValidateHost, validateTargetUrl } from '../security/ssrf.ts';
import type {
  ModuleExecutionResult,
  RawFinding,
  ScanStageId,
  ScanStageState,
  StageStatus,
} from '../types.ts';
import { runAdditionalConfigModule } from './modules/additionalConfig.ts';
import { runCookieSecurityModule } from './modules/cookieSecurity.ts';
import { runDnsSecurityModule } from './modules/dnsSecurity.ts';
import { runHttpConfigModule } from './modules/httpConfig.ts';
import { runHttpsTlsModule } from './modules/httpsTls.ts';
import { runMixedContentModule } from './modules/mixedContent.ts';
import { runPublicExposureModule } from './modules/publicExposure.ts';
import { runSecurityHeadersModule } from './modules/securityHeaders.ts';
import { runVulnIntelModule } from './modules/vulnIntel.ts';
import { calculateSecurityScore } from './scoring.ts';

const activeControllers = new Map<string, AbortController>();

export const ORDERED_STAGES: Array<{ id: ScanStageId; label: string }> = [
  { id: 'URL_VALIDATION', label: 'URL validation' },
  { id: 'OWNERSHIP_VERIFICATION', label: 'Domain ownership verification' },
  { id: 'DNS_RESOLUTION', label: 'DNS resolution' },
  { id: 'HTTPS_TLS', label: 'HTTPS and TLS inspection' },
  { id: 'SECURITY_HEADERS', label: 'Security headers inspection' },
  { id: 'DNS_SECURITY', label: 'DNS security inspection' },
  { id: 'HTTP_CONFIG', label: 'HTTP configuration inspection' },
  { id: 'COOKIE_SECURITY', label: 'Cookie security inspection' },
  { id: 'PUBLIC_EXPOSURE', label: 'Public exposure checks' },
  { id: 'VULNERABILITY_INTEL', label: 'Vulnerability intelligence' },
  { id: 'FINDINGS_EVALUATION', label: 'Findings evaluation' },
  { id: 'GEMINI_EXPLANATIONS', label: 'Gemini explanations' },
  { id: 'PDF_REPORT', label: 'PDF report generation' },
];

export function createInitialStages(): ScanStageState[] {
  return ORDERED_STAGES.map((s) => ({
    id: s.id,
    label: s.label,
    status: 'PENDING',
    message: 'Waiting to start',
    startedAt: null,
    completedAt: null,
    durationMs: null,
  }));
}

function fingerprintFinding(f: RawFinding): string {
  return crypto
    .createHash('sha256')
    .update(`${f.check_id}|${f.module}|${f.title}`)
    .digest('hex')
    .slice(0, 16);
}

export function cancelScanJob(scanId: string): boolean {
  const controller = activeControllers.get(scanId);
  if (controller) {
    controller.abort();
    activeControllers.delete(scanId);
    return true;
  }
  return false;
}

export function startScanJobInBackground(params: {
  scanId: string;
  userId: string;
  domainId: string;
  targetUrl: string;
  hostname: string;
  dkimSelector?: string;
}): void {
  const controller = new AbortController();
  activeControllers.set(params.scanId, controller);

  setImmediate(async () => {
    try {
      await executeScanPipeline({ ...params, signal: controller.signal });
    } catch (err) {
      const db = getDb();
      const message = err instanceof Error ? err.message : 'Unexpected scanner error';
      const status = controller.signal.aborted ? 'CANCELLED' : 'FAILED';
      db.prepare(
        `UPDATE scan_jobs SET status = ?, error_message = ?, completed_at = ? WHERE id = ?`
      ).run(status, message, new Date().toISOString(), params.scanId);
    } finally {
      activeControllers.delete(params.scanId);
    }
  });
}

async function executeScanPipeline(params: {
  scanId: string;
  userId: string;
  domainId: string;
  targetUrl: string;
  hostname: string;
  dkimSelector?: string;
  signal: AbortSignal;
}): Promise<void> {
  const db = getDb();
  const stages = createInitialStages();
  const startedAt = new Date().toISOString();

  db.prepare(
    `UPDATE scan_jobs SET status = 'RUNNING', started_at = ?, stages_json = ? WHERE id = ?`
  ).run(startedAt, JSON.stringify(stages), params.scanId);

  const persistStages = (currentStage: ScanStageId) => {
    db.prepare(
      `UPDATE scan_jobs SET current_stage = ?, stages_json = ? WHERE id = ?`
    ).run(currentStage, JSON.stringify(stages), params.scanId);
  };

  const runStage = async <T>(
    id: ScanStageId,
    fn: () => Promise<{ status: StageStatus; message: string; value: T }>
  ): Promise<T> => {
    if (params.signal.aborted) throw new Error('Scan cancelled by user.');
    const stage = stages.find((s) => s.id === id)!;
    stage.status = 'RUNNING';
    stage.startedAt = new Date().toISOString();
    stage.message = 'Inspecting…';
    persistStages(id);

    const t0 = Date.now();
    try {
      const out = await fn();
      stage.status = out.status;
      stage.message = out.message;
      stage.completedAt = new Date().toISOString();
      stage.durationMs = Date.now() - t0;
      persistStages(id);
      return out.value;
    } catch (err) {
      stage.status = params.signal.aborted ? 'SKIPPED' : 'FAILED';
      stage.message = err instanceof Error ? err.message : 'Stage failed';
      stage.completedAt = new Date().toISOString();
      stage.durationMs = Date.now() - t0;
      persistStages(id);
      throw err;
    }
  };

  const moduleResults: ModuleExecutionResult[] = [];
  const allFindings: RawFinding[] = [];
  let hadPartialError = false;

  const recordModule = (res: ModuleExecutionResult) => {
    moduleResults.push(res);
    allFindings.push(...res.findings);
    db.prepare(
      `INSERT INTO scan_results (id, scan_id, module_name, status, duration_ms, checks_run, summary, raw_metadata_json, executed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      cryptoRandomId('mod'),
      params.scanId,
      res.moduleName,
      res.status,
      res.durationMs,
      res.checksRun,
      res.summary,
      JSON.stringify(res.metadata ?? {}),
      new Date().toISOString()
    );
    if (res.status === 'ERROR' || res.status === 'NOT_TESTED') {
      hadPartialError = true;
    }
  };

  // Stage 1: URL validation
  const validated = await runStage('URL_VALIDATION', async () => {
    const check = validateTargetUrl(params.targetUrl);
    if (!check.valid || !check.normalizedUrl || !check.hostname) {
      throw new Error(check.error || 'Target URL failed validation.');
    }
    return {
      status: 'COMPLETED',
      message: `Validated ${check.normalizedUrl}`,
      value: check,
    };
  });

  // Stage 2: Ownership verification double-check
  const domainRow = await runStage('OWNERSHIP_VERIFICATION', async () => {
    const row = db
      .prepare(`SELECT status, verified_at, verification_method FROM domains WHERE id = ? AND user_id = ?`)
      .get(params.domainId, params.userId) as
      | { status: string; verified_at: string | null; verification_method: string | null }
      | undefined;
    if (!row || row.status !== 'VERIFIED') {
      throw new Error('Domain ownership is not verified. Complete DNS TXT or file verification first.');
    }
    return {
      status: 'COMPLETED',
      message: `Verified via ${row.verification_method || 'ownership check'}`,
      value: row,
    };
  });

  // Stage 3: DNS resolution + SSRF IP pinning
  const resolved = await runStage('DNS_RESOLUTION', async () => {
    const host = await resolveAndValidateHost(validated.hostname!, config.scanner.dnsTimeoutMs);
    return {
      status: 'COMPLETED',
      message: `Resolved ${host.hostname} to ${host.addresses.length} public address(es) (${host.pinnedAddress})`,
      value: host,
    };
  });

  // Stage 4: HTTPS & TLS inspection
  await runStage('HTTPS_TLS', async () => {
    const mod = await runHttpsTlsModule({
      hostname: resolved.hostname,
      pinnedIp: resolved.pinnedAddress,
      signal: params.signal,
    });
    recordModule(mod);
    return {
      status: mod.status === 'FAIL' ? 'WARNING' : mod.status === 'ERROR' ? 'FAILED' : 'COMPLETED',
      message: mod.summary,
      value: mod,
    };
  }).catch(() => {
    hadPartialError = true;
  });

  // Fetch landing response once for headers, HTTP config, cookies, vuln intel, mixed content, and additional config
  let landingRes: Awaited<ReturnType<typeof safeHttpRequest>> | null = null;
  let landingError: string | null = null;
  try {
    landingRes = await safeHttpRequest(validated.normalizedUrl!, {
      method: 'GET',
      timeoutMs: config.scanner.requestTimeoutMs,
      followRedirects: true,
      maxRedirects: config.scanner.maxRedirects,
      authorizedHostname: resolved.hostname,
      signal: params.signal,
    });
  } catch (err) {
    landingError = err instanceof Error ? err.message : 'Unable to fetch target URL';
    if (params.signal.aborted) throw err;
    hadPartialError = true;
  }

  const isHttps = landingRes ? landingRes.url.startsWith('https://') : validated.protocol === 'https:';

  // Stage 5: Security headers inspection
  await runStage('SECURITY_HEADERS', async () => {
    if (!landingRes) {
      recordModule({
        moduleName: 'SECURITY_HEADERS',
        status: 'ERROR',
        durationMs: 0,
        checksRun: 0,
        summary: `Skipped due to fetch error: ${landingError}`,
        findings: [],
      });
      return { status: 'FAILED', message: landingError || 'HTTP fetch failed', value: null };
    }
    const mod = runSecurityHeadersModule({
      affectedUrl: landingRes.url,
      headers: landingRes.headers,
      isHttps,
    });
    recordModule(mod);
    return { status: mod.status === 'FAIL' ? 'WARNING' : 'COMPLETED', message: mod.summary, value: mod };
  }).catch(() => {
    hadPartialError = true;
  });

  // Stage 6: DNS security inspection
  await runStage('DNS_SECURITY', async () => {
    const mod = await runDnsSecurityModule({
      hostname: resolved.hostname,
      dkimSelector: params.dkimSelector,
    });
    recordModule(mod);
    return { status: mod.status === 'FAIL' ? 'WARNING' : 'COMPLETED', message: mod.summary, value: mod };
  }).catch(() => {
    hadPartialError = true;
  });

  // Stage 7: HTTP configuration inspection
  await runStage('HTTP_CONFIG', async () => {
    if (!landingRes) {
      recordModule({
        moduleName: 'HTTP_CONFIG',
        status: 'ERROR',
        durationMs: 0,
        checksRun: 0,
        summary: `Skipped due to fetch error: ${landingError}`,
        findings: [],
      });
      return { status: 'FAILED', message: landingError || 'HTTP fetch failed', value: null };
    }
    const mod = runHttpConfigModule({ response: landingRes });
    recordModule(mod);
    return { status: mod.status === 'FAIL' ? 'WARNING' : 'COMPLETED', message: mod.summary, value: mod };
  }).catch(() => {
    hadPartialError = true;
  });

  // Stage 8: Cookie security inspection
  await runStage('COOKIE_SECURITY', async () => {
    if (!landingRes) {
      recordModule({
        moduleName: 'COOKIE_SECURITY',
        status: 'ERROR',
        durationMs: 0,
        checksRun: 0,
        summary: `Skipped due to fetch error: ${landingError}`,
        findings: [],
      });
      return { status: 'FAILED', message: landingError || 'HTTP fetch failed', value: null };
    }
    const mod = runCookieSecurityModule({
      affectedUrl: landingRes.url,
      rawSetCookies: landingRes.rawSetCookies,
      isHttps,
    });
    recordModule(mod);
    return { status: mod.status === 'FAIL' ? 'WARNING' : 'COMPLETED', message: mod.summary, value: mod };
  }).catch(() => {
    hadPartialError = true;
  });

  // Stage 9: Public exposure checks (+ Mixed Content & Additional Config folded cleanly)
  await runStage('PUBLIC_EXPOSURE', async () => {
    const mod = await runPublicExposureModule({
      baseUrl: landingRes ? landingRes.url : validated.normalizedUrl!,
      hostname: resolved.hostname,
      landingBody: landingRes?.body || '',
      signal: params.signal,
    });
    recordModule(mod);

    if (landingRes) {
      const mxc = runMixedContentModule({
        affectedUrl: landingRes.url,
        html: landingRes.body,
        isHttps,
      });
      recordModule(mxc);

      const add = runAdditionalConfigModule({
        affectedUrl: landingRes.url,
        hostname: resolved.hostname,
        headers: landingRes.headers,
        html: landingRes.body,
      });
      recordModule(add);
    }

    return { status: mod.status === 'FAIL' ? 'WARNING' : 'COMPLETED', message: mod.summary, value: mod };
  }).catch(() => {
    hadPartialError = true;
  });

  // Stage 10: Vulnerability intelligence
  await runStage('VULNERABILITY_INTEL', async () => {
    if (!landingRes) {
      recordModule({
        moduleName: 'VULNERABILITY_INTEL',
        status: 'NOT_TESTED',
        durationMs: 0,
        checksRun: 0,
        summary: 'Skipped because HTTP headers were unavailable.',
        findings: [],
      });
      return { status: 'SKIPPED', message: 'No response headers to fingerprint.', value: null };
    }
    const mod = await runVulnIntelModule({
      affectedUrl: landingRes.url,
      headers: landingRes.headers,
      html: landingRes.body,
      userId: params.userId,
    });
    recordModule(mod);
    return {
      status: mod.status === 'ERROR' ? 'WARNING' : 'COMPLETED',
      message: mod.summary,
      value: mod,
    };
  }).catch(() => {
    hadPartialError = true;
  });

  // Stage 11: Findings evaluation & deterministic scoring
  const scoreBreakdown = await runStage('FINDINGS_EVALUATION', async () => {
    const score = calculateSecurityScore(moduleResults, allFindings);

    // Compare against prior scan for this domain to detect REOPENED findings
    const priorScan = db
      .prepare(
        `SELECT id FROM scan_jobs WHERE domain_id = ? AND id != ? AND status IN ('COMPLETED', 'COMPLETED_PARTIAL')
         ORDER BY completed_at DESC LIMIT 1`
      )
      .get(params.domainId, params.scanId) as { id: string } | undefined;

    const priorFingerprints = new Map<string, string>();
    if (priorScan) {
      const priorFindings = db
        .prepare(`SELECT fingerprint, workflow_state, status FROM security_findings WHERE scan_id = ?`)
        .all(priorScan.id) as Array<{ fingerprint: string; workflow_state: string; status: string }>;
      for (const pf of priorFindings) {
        priorFingerprints.set(pf.fingerprint, pf.workflow_state);
      }

      // Mark previously RESOLVED_AWAITING_VERIFICATION items whose fingerprint is now PASS as RESOLVED_VERIFIED
      const nowPassFps = new Set(allFindings.filter((f) => f.status === 'PASS').map(fingerprintFinding));
      for (const pf of priorFindings) {
        if (pf.workflow_state === 'RESOLVED_AWAITING_VERIFICATION' && nowPassFps.has(pf.fingerprint)) {
          db.prepare(
            `UPDATE security_findings SET workflow_state = 'RESOLVED_VERIFIED', updated_at = ? WHERE scan_id = ? AND fingerprint = ?`
          ).run(new Date().toISOString(), priorScan.id, pf.fingerprint);
        }
      }
    }

    const insertFinding = db.prepare(
      `INSERT INTO security_findings (
        id, scan_id, domain_id, fingerprint, check_id, module, title, category, status, severity,
        confidence, workflow_state, technical_description, evidence_json, affected_url,
        remediation_summary, ai_explanation_json, detected_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`
    );

    const now = new Date().toISOString();
    for (const f of allFindings) {
      const fp = fingerprintFinding(f);
      const prevState = priorFingerprints.get(fp);
      const workflowState =
        prevState === 'RESOLVED_AWAITING_VERIFICATION' && (f.status === 'FAIL' || f.status === 'WARNING')
          ? 'REOPENED'
          : prevState === 'RESOLVED_VERIFIED' && (f.status === 'FAIL' || f.status === 'WARNING')
            ? 'REOPENED'
            : f.category === 'INCONCLUSIVE_RESULT'
              ? 'NEEDS_MANUAL_REVIEW'
              : 'OPEN';

      insertFinding.run(
        cryptoRandomId('fnd'),
        params.scanId,
        params.domainId,
        fp,
        f.check_id,
        f.module,
        f.title,
        f.category,
        f.status,
        f.severity,
        f.confidence,
        workflowState,
        f.technical_description,
        JSON.stringify(f.evidence),
        f.affected_url,
        f.remediation_summary,
        f.timestamp || now,
        now
      );
    }

    db.prepare(
      `UPDATE scan_jobs SET security_score = ?, score_breakdown_json = ?, coverage_percent = ?, findings_summary_json = ? WHERE id = ?`
    ).run(
      score.overallScore,
      JSON.stringify(score),
      score.coveragePercent,
      JSON.stringify({
        total: allFindings.length,
        actionable: allFindings.filter((f) => f.status === 'FAIL' || f.status === 'WARNING').length,
        passed: allFindings.filter((f) => f.status === 'PASS').length,
        errors: allFindings.filter((f) => f.status === 'ERROR').length,
        notTested: allFindings.filter((f) => f.status === 'NOT_TESTED').length,
        severityCounts: score.severityCounts,
      }),
      params.scanId
    );

    return {
      status: 'COMPLETED',
      message: `Score ${score.overallScore}/100 · Coverage ${score.coveragePercent}% · ${allFindings.length} checks evaluated`,
      value: score,
    };
  });

  // Stage 12: Gemini AI Explanations
  const aiResult = await runStage('GEMINI_EXPLANATIONS', async () => {
    const res = await generateFindingExplanations({
      hostname: resolved.hostname,
      findings: allFindings,
      userId: params.userId,
    });

    if (res.available) {
      const updateStmt = db.prepare(
        `UPDATE security_findings SET ai_explanation_json = ?, updated_at = ? WHERE scan_id = ? AND check_id = ?`
      );
      const now = new Date().toISOString();
      for (const [checkId, exp] of Object.entries(res.explanations)) {
        updateStmt.run(JSON.stringify(exp), now, params.scanId, checkId);
      }
      db.prepare(`UPDATE scan_jobs SET ai_status = 'COMPLETED', ai_notice = NULL WHERE id = ?`).run(
        params.scanId
      );
      return {
        status: 'COMPLETED',
        message: `Generated explanations for ${Object.keys(res.explanations).length} actionable finding(s)`,
        value: res,
      };
    }

    db.prepare(`UPDATE scan_jobs SET ai_status = 'UNAVAILABLE', ai_notice = ? WHERE id = ?`).run(
      res.notice,
      params.scanId
    );
    return {
      status: 'WARNING',
      message: 'AI explanation unavailable — technical findings complete.',
      value: res,
    };
  });

  // Stage 13: Pre-generate PDF report metadata
  await runStage('PDF_REPORT', async () => {
    const findingsRows = db
      .prepare(`SELECT * FROM security_findings WHERE scan_id = ?`)
      .all(params.scanId) as Array<Record<string, unknown>>;

    const pdfBuffer = await generateSecurityReportPdf({
      scanId: params.scanId,
      hostname: resolved.hostname,
      targetUrl: validated.normalizedUrl!,
      verifiedAt: domainRow.verified_at,
      verificationMethod: domainRow.verification_method,
      assessmentDate: new Date().toISOString(),
      status: hadPartialError ? 'COMPLETED_PARTIAL' : 'COMPLETED',
      score: scoreBreakdown,
      aiNotice: aiResult.notice,
      findings: findingsRows.map((r) => ({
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

    const filename = `nuble-cy-scanner-${resolved.hostname}-${params.scanId.slice(0, 10)}.pdf`;
    db.prepare(
      `INSERT INTO pdf_reports (id, scan_id, user_id, filename, byte_size, generated_at) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(cryptoRandomId('rpt'), params.scanId, params.userId, filename, pdfBuffer.length, new Date().toISOString());

    return {
      status: 'COMPLETED',
      message: `Report ready (${Math.round(pdfBuffer.length / 1024)} KB)`,
      value: filename,
    };
  });

  const finalStatus = params.signal.aborted
    ? 'CANCELLED'
    : hadPartialError
      ? 'COMPLETED_PARTIAL'
      : 'COMPLETED';

  db.prepare(`UPDATE scan_jobs SET status = ?, completed_at = ? WHERE id = ?`).run(
    finalStatus,
    new Date().toISOString(),
    params.scanId
  );

  writeAuditLog({
    userId: params.userId,
    action: 'SCAN_COMPLETED',
    resourceType: 'SCAN',
    resourceId: params.scanId,
    details: {
      hostname: resolved.hostname,
      status: finalStatus,
      score: scoreBreakdown.overallScore,
      coveragePercent: scoreBreakdown.coveragePercent,
    },
  });
}
