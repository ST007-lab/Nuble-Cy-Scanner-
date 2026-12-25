import type { IncomingHttpHeaders } from 'node:http';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

function headerStr(headers: IncomingHttpHeaders, key: string): string | null {
  const val = headers[key.toLowerCase()];
  if (typeof val === 'string') return val.trim();
  if (Array.isArray(val)) return val.join('; ').trim();
  return null;
}

export function runAdditionalConfigModule(params: {
  affectedUrl: string;
  hostname: string;
  headers: IncomingHttpHeaders;
  html: string;
}): ModuleExecutionResult {
  const started = Date.now();
  const now = new Date().toISOString();
  const findings: RawFinding[] = [];
  const { headers, affectedUrl, hostname, html } = params;
  let checksRun = 0;

  // 1. CORS wildcard + credentials check
  checksRun += 1;
  const acao = headerStr(headers, 'access-control-allow-origin');
  const acac = headerStr(headers, 'access-control-allow-credentials');
  if (acao === '*' && acac?.toLowerCase() === 'true') {
    findings.push({
      check_id: 'CFG-001',
      module: 'ADDITIONAL_CONFIG',
      title: 'Unsafe CORS Configuration (Wildcard With Credentials)',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      technical_description: 'Access-Control-Allow-Origin is "*" alongside Access-Control-Allow-Credentials: true.',
      evidence: { 'Access-Control-Allow-Origin': acao, 'Access-Control-Allow-Credentials': acac },
      affected_url: affectedUrl,
      remediation_summary: 'Replace the wildcard origin with an explicit allowlist of trusted origins when credentials are enabled.',
      timestamp: now,
    });
  } else if (acao === '*') {
    findings.push({
      check_id: 'CFG-001',
      module: 'ADDITIONAL_CONFIG',
      title: 'Wildcard CORS Header on HTML Response',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'MEDIUM',
      technical_description: 'Access-Control-Allow-Origin: * allows any origin to read this response. Confirm this is intentional public content.',
      evidence: { 'Access-Control-Allow-Origin': acao, 'Access-Control-Allow-Credentials': acac },
      affected_url: affectedUrl,
      remediation_summary: 'Restrict CORS headers on non-public or authenticated endpoints to approved origins only.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'CFG-001',
      module: 'ADDITIONAL_CONFIG',
      title: 'No Permissive Wildcard CORS Detected',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'The root response does not expose a wildcard CORS policy with credentials.',
      evidence: { 'Access-Control-Allow-Origin': acao },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 2. Cross-Origin-Opener-Policy
  checksRun += 1;
  const coop = headerStr(headers, 'cross-origin-opener-policy');
  if (!coop) {
    findings.push({
      check_id: 'CFG-002',
      module: 'ADDITIONAL_CONFIG',
      title: 'Cross-Origin-Opener-Policy Not Set',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'WARNING',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'COOP helps isolate browsing contexts from cross-origin windows.',
      evidence: { header: 'Cross-Origin-Opener-Policy', observed: null, expected: 'same-origin' },
      affected_url: affectedUrl,
      remediation_summary: 'Consider setting Cross-Origin-Opener-Policy: same-origin if your app does not rely on cross-origin popups.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'CFG-002',
      module: 'ADDITIONAL_CONFIG',
      title: 'Cross-Origin-Opener-Policy Configured',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `COOP is set to "${coop}".`,
      evidence: { header: 'Cross-Origin-Opener-Policy', observed: coop },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 3. Subresource Integrity (SRI) on external scripts
  checksRun += 1;
  const scriptRegex = /<script\b([^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*)>/gi;
  const missingSri: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = scriptRegex.exec(html)) !== null) {
    const attrs = match[1];
    const src = match[2];
    try {
      const scriptHost = new URL(src).hostname.toLowerCase();
      if (scriptHost !== hostname.toLowerCase() && !scriptHost.endsWith(`.${hostname.toLowerCase()}`)) {
        if (!/\bintegrity\s*=/i.test(attrs) && missingSri.length < 10) {
          missingSri.push(src);
        }
      }
    } catch {
      // Ignore malformed script URL
    }
  }
  if (missingSri.length > 0) {
    findings.push({
      check_id: 'CFG-003',
      module: 'ADDITIONAL_CONFIG',
      title: 'External Scripts Without Subresource Integrity (SRI)',
      category: 'POTENTIAL_RISK',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description: `${missingSri.length} third-party script(s) loaded without an integrity attribute.`,
      evidence: { scriptsMissingSri: missingSri },
      affected_url: affectedUrl,
      remediation_summary: 'Add SHA-384 integrity and crossorigin="anonymous" attributes to static third-party CDN scripts.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'CFG-003',
      module: 'ADDITIONAL_CONFIG',
      title: 'No Unprotected Third-Party Scripts Detected',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'External script tags either include SRI integrity attributes or no third-party scripts were observed.',
      evidence: { scriptsMissingSri: [] },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 4. Target=_blank reverse tabnabbing / rel check
  checksRun += 1;
  const blankNoRel = /<a\b[^>]*target\s*=\s*["']_blank["'](?![^>]*rel\s*=\s*["'][^"']*noopener)[^>]*>/gi;
  const blankMatches = html.match(blankNoRel) || [];
  if (blankMatches.length > 0) {
    findings.push({
      check_id: 'CFG-004',
      module: 'ADDITIONAL_CONFIG',
      title: 'External Links Using target="_blank" Without rel="noopener"',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'WARNING',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `Detected ${blankMatches.length} anchor tag(s) opening a new tab without an explicit rel="noopener". (Modern browsers imply noopener by default, but explicit declaration remains good hygiene.)`,
      evidence: { count: blankMatches.length },
      affected_url: affectedUrl,
      remediation_summary: 'Add rel="noopener noreferrer" to links that use target="_blank".',
      timestamp: now,
    });
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING');
  return {
    moduleName: 'ADDITIONAL_CONFIG',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun,
    summary: `Checked CORS policy, COOP isolation, SRI attributes, and tab hygiene.`,
    findings,
  };
}
