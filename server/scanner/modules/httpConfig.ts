import type { SafeHttpResponse } from '../../security/httpClient.ts';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

export function runHttpConfigModule(params: {
  response: SafeHttpResponse;
}): ModuleExecutionResult {
  const started = Date.now();
  const now = new Date().toISOString();
  const { response } = params;
  const headers = response.headers;
  const findings: RawFinding[] = [];
  let checksRun = 0;

  // 1. HTTP status code evaluation
  checksRun += 1;
  if (response.statusCode >= 200 && response.statusCode < 300) {
    findings.push({
      check_id: 'HTTP-001',
      module: 'HTTP_CONFIG',
      title: `Expected HTTP Status (${response.statusCode})`,
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `The target responded with HTTP ${response.statusCode} after ${response.redirectChain.length} redirect(s).`,
      evidence: { statusCode: response.statusCode, redirects: response.redirectChain },
      affected_url: response.url,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HTTP-001',
      module: 'HTTP_CONFIG',
      title: `Unexpected HTTP Status Code (${response.statusCode})`,
      category: 'INCONCLUSIVE_RESULT',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'MEDIUM',
      technical_description: `The primary URL returned HTTP ${response.statusCode} instead of a 2xx success status.`,
      evidence: { statusCode: response.statusCode, redirects: response.redirectChain },
      affected_url: response.url,
      remediation_summary: 'Confirm whether this status code is intentional (e.g., maintenance page, WAF challenge, or authentication gate).',
      timestamp: now,
    });
  }

  // 2. Server version disclosure
  checksRun += 1;
  const serverHeader = typeof headers.server === 'string' ? headers.server.trim() : null;
  const serverDisclosesVersion = Boolean(serverHeader && /\/[\d.]+/.test(serverHeader));
  if (serverDisclosesVersion) {
    findings.push({
      check_id: 'HTTP-002',
      module: 'HTTP_CONFIG',
      title: 'Server Header Discloses Software Version',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description: `The HTTP Server header exposes a specific version string ("${serverHeader}").`,
      evidence: { header: 'Server', observed: serverHeader },
      affected_url: response.url,
      remediation_summary: 'Configure your web server or reverse proxy to suppress exact version numbers (e.g., server_tokens off in Nginx).',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HTTP-002',
      module: 'HTTP_CONFIG',
      title: serverHeader ? 'Server Header Without Version Number' : 'Server Header Suppressed',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: serverHeader
        ? `Server header advertises "${serverHeader}" without an explicit version number.`
        : 'No Server header was returned.',
      evidence: { header: 'Server', observed: serverHeader },
      affected_url: response.url,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 3. X-Powered-By / framework header disclosure
  checksRun += 1;
  const poweredBy = typeof headers['x-powered-by'] === 'string' ? headers['x-powered-by'].trim() : null;
  const aspNetVer = typeof headers['x-aspnet-version'] === 'string' ? headers['x-aspnet-version'].trim() : null;
  if (poweredBy || aspNetVer) {
    findings.push({
      check_id: 'HTTP-003',
      module: 'HTTP_CONFIG',
      title: 'Application Framework Information Disclosed',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description: 'Response headers reveal backend technology stack details that assist reconnaissance.',
      evidence: { 'X-Powered-By': poweredBy, 'X-AspNet-Version': aspNetVer },
      affected_url: response.url,
      remediation_summary: 'Remove X-Powered-By and X-AspNet-Version response headers in your application or proxy configuration.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HTTP-003',
      module: 'HTTP_CONFIG',
      title: 'Framework Headers Suppressed',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'Neither X-Powered-By nor X-AspNet-Version was observed.',
      evidence: { 'X-Powered-By': null, 'X-AspNet-Version': null },
      affected_url: response.url,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 4. Excessive redirect chain length
  checksRun += 1;
  if (response.redirectChain.length > 2) {
    findings.push({
      check_id: 'HTTP-004',
      module: 'HTTP_CONFIG',
      title: 'Multi-Hop Redirect Chain Detected',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'WARNING',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `The page redirected ${response.redirectChain.length} times before reaching the final URL.`,
      evidence: { redirectCount: response.redirectChain.length, chain: response.redirectChain },
      affected_url: response.url,
      remediation_summary: 'Collapse intermediate hops so visitors reach the canonical HTTPS URL in a single redirect.',
      timestamp: now,
    });
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING');
  return {
    moduleName: 'HTTP_CONFIG',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun,
    summary: `HTTP ${response.statusCode} · ${response.redirectChain.length} redirect(s) · ${response.byteLength} bytes inspected.`,
    findings,
  };
}
