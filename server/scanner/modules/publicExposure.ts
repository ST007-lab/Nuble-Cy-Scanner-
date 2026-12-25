import { safeHttpRequest } from '../../security/httpClient.ts';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

interface ExposureCheckTarget {
  checkId: string;
  path: string;
  label: string;
  kind: 'SENSITIVE_INDICATOR' | 'GOOD_PRACTICE';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  expectedContentTypes?: RegExp;
}

// Restricted predefined list of safe indicator paths.
// Sensitive indicator paths use HEAD requests ONLY so no file contents or secrets are downloaded or stored.
const PREDEFINED_PATHS: ExposureCheckTarget[] = [
  {
    checkId: 'EXP-001',
    path: '/.well-known/security.txt',
    label: 'security.txt Disclosure Policy',
    kind: 'GOOD_PRACTICE',
    severity: 'INFORMATIONAL',
  },
  {
    checkId: 'EXP-002',
    path: '/robots.txt',
    label: 'robots.txt Presence',
    kind: 'GOOD_PRACTICE',
    severity: 'INFORMATIONAL',
  },
  {
    checkId: 'EXP-003',
    path: '/.git/HEAD',
    label: 'Exposed Git Metadata Indicator',
    kind: 'SENSITIVE_INDICATOR',
    severity: 'HIGH',
    expectedContentTypes: /text\/plain|application\/octet-stream/i,
  },
  {
    checkId: 'EXP-004',
    path: '/.env',
    label: 'Exposed Environment Configuration Indicator',
    kind: 'SENSITIVE_INDICATOR',
    severity: 'CRITICAL',
    expectedContentTypes: /text\/plain|application\/octet-stream/i,
  },
  {
    checkId: 'EXP-005',
    path: '/backup.zip',
    label: 'Public Backup Archive Indicator',
    kind: 'SENSITIVE_INDICATOR',
    severity: 'HIGH',
    expectedContentTypes: /zip|octet-stream|compressed/i,
  },
  {
    checkId: 'EXP-006',
    path: '/phpinfo.php',
    label: 'Debug phpinfo Indicator',
    kind: 'SENSITIVE_INDICATOR',
    severity: 'MEDIUM',
    expectedContentTypes: /text\/html/i,
  },
];

export async function runPublicExposureModule(params: {
  baseUrl: string;
  hostname: string;
  landingBody: string;
  signal?: AbortSignal;
  __testAllowLoopback?: boolean;
}): Promise<ModuleExecutionResult> {
  const started = Date.now();
  const now = new Date().toISOString();
  const findings: RawFinding[] = [];
  let checksRun = 0;

  // Check landing page HTML for directory listing indicators
  checksRun += 1;
  const hasDirListing =
    /<title>\s*Index of\s*\//i.test(params.landingBody) &&
    /Parent Directory/i.test(params.landingBody);
  if (hasDirListing) {
    findings.push({
      check_id: 'EXP-000',
      module: 'PUBLIC_EXPOSURE',
      title: 'Public Directory Listing Enabled',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      technical_description: 'The root page displays an automated web server directory index.',
      evidence: { indicator: '<title>Index of /</title> + Parent Directory link' },
      affected_url: params.baseUrl,
      remediation_summary: 'Disable automatic directory indexing (e.g., Options -Indexes in Apache, autoindex off in Nginx).',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'EXP-000',
      module: 'PUBLIC_EXPOSURE',
      title: 'No Directory Listing Indicator on Root',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'No automated directory listing HTML signature was detected on the landing page.',
      evidence: { indicatorFound: false },
      affected_url: params.baseUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  for (const target of PREDEFINED_PATHS) {
    if (params.signal?.aborted) break;
    checksRun += 1;
    const url = new URL(target.path, params.baseUrl).toString();
    try {
      // Strictly HEAD-only — never downloads or stores contents of sensitive files or secrets
      const res = await safeHttpRequest(url, {
        method: 'HEAD',
        timeoutMs: 4500,
        followRedirects: false,
        authorizedHostname: params.hostname,
        signal: params.signal,
        __testAllowLoopback: params.__testAllowLoopback,
        readBody: false,
      });

      const contentType =
        typeof res.headers['content-type'] === 'string' ? res.headers['content-type'] : '';

      if (target.kind === 'GOOD_PRACTICE') {
        const exists = res.statusCode >= 200 && res.statusCode < 300;
        findings.push({
          check_id: target.checkId,
          module: 'PUBLIC_EXPOSURE',
          title: exists ? `${target.label} Found` : `${target.label} Not Published`,
          category: 'INFORMATIONAL_OBSERVATION',
          status: exists ? 'PASS' : 'WARNING',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          technical_description: exists
            ? `${target.path} returned HTTP ${res.statusCode}.`
            : `${target.path} returned HTTP ${res.statusCode}.`,
          evidence: { path: target.path, statusCode: res.statusCode, contentType: contentType || null },
          affected_url: url,
          remediation_summary:
            target.path === '/.well-known/security.txt' && !exists
              ? 'Publish a security.txt file with vulnerability disclosure contact instructions per RFC 9116.'
              : 'Review periodically to ensure no internal routes are listed unintentionally.',
          timestamp: now,
        });
        continue;
      }

      // Sensitive indicator evaluation — avoid false positives from SPA 200 HTML fallbacks on non-HTML targets
      const isHtmlFallback =
        target.path !== '/phpinfo.php' && /text\/html/i.test(contentType);
      if (res.statusCode === 200 && !isHtmlFallback) {
        const typeMatches = !target.expectedContentTypes || target.expectedContentTypes.test(contentType);
        if (typeMatches) {
          findings.push({
            check_id: target.checkId,
            module: 'PUBLIC_EXPOSURE',
            title: `Potential ${target.label}`,
            category: 'POTENTIAL_RISK',
            status: 'FAIL',
            severity: target.path === '/.env' ? 'CRITICAL' : target.severity,
            confidence: 'MEDIUM',
            technical_description: `HEAD check for ${target.path} returned HTTP 200 (${contentType || 'no Content-Type'}). No file body was downloaded or stored.`,
            evidence: {
              path: target.path,
              statusCode: res.statusCode,
              contentType: contentType || null,
              contentDownloaded: false,
            },
            affected_url: url,
            remediation_summary: `Verify manually whether ${target.path} is actually exposed. If present, remove it from the public web root, deny access at the reverse proxy, and rotate any exposed credentials.`,
            timestamp: now,
          });
        } else {
          findings.push({
            check_id: target.checkId,
            module: 'PUBLIC_EXPOSURE',
            title: `Ambiguous Response for ${target.path} (Manual Review)`,
            category: 'INCONCLUSIVE_RESULT',
            status: 'WARNING',
            severity: 'LOW',
            confidence: 'LOW',
            technical_description: `HEAD check returned HTTP 200 with unexpected Content-Type (${contentType || 'none'}).`,
            evidence: { path: target.path, statusCode: res.statusCode, contentType: contentType || null },
            affected_url: url,
            remediation_summary: 'Confirm your server returns 404 or 403 for restricted configuration and backup paths.',
            timestamp: now,
          });
        }
      } else {
        findings.push({
          check_id: target.checkId,
          module: 'PUBLIC_EXPOSURE',
          title: `${target.label} Not Exposed`,
          category: 'INFORMATIONAL_OBSERVATION',
          status: 'PASS',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          technical_description: isHtmlFallback
            ? `HEAD check returned HTTP 200 with text/html (likely SPA fallback route), not a raw artifact.`
            : `HEAD check returned HTTP ${res.statusCode}.`,
          evidence: { path: target.path, statusCode: res.statusCode, contentType: contentType || null },
          affected_url: url,
          remediation_summary: 'No action required.',
          timestamp: now,
        });
      }
    } catch (err) {
      findings.push({
        check_id: target.checkId,
        module: 'PUBLIC_EXPOSURE',
        title: `Check for ${target.path} Inconclusive`,
        category: 'INCONCLUSIVE_RESULT',
        status: 'ERROR',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        technical_description: `HEAD request to ${target.path} encountered a network error or timeout.`,
        evidence: { path: target.path, error: err instanceof Error ? err.message : 'Request error' },
        affected_url: url,
        remediation_summary: 'Verify endpoint availability and re-run the assessment.',
        timestamp: now,
      });
    }
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING' || f.status === 'ERROR');
  return {
    moduleName: 'PUBLIC_EXPOSURE',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun,
    summary: `Performed ${checksRun} safe HEAD-only exposure indicator checks (no secrets downloaded).`,
    findings,
  };
}
