import type { IncomingHttpHeaders } from 'node:http';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

function headerVal(headers: IncomingHttpHeaders, name: string): string | null {
  const raw = headers[name.toLowerCase()];
  if (typeof raw === 'string') return raw.trim();
  if (Array.isArray(raw)) return raw.join('; ').trim();
  return null;
}

export function runSecurityHeadersModule(params: {
  affectedUrl: string;
  headers: IncomingHttpHeaders;
  isHttps: boolean;
}): ModuleExecutionResult {
  const started = Date.now();
  const now = new Date().toISOString();
  const { headers, affectedUrl, isHttps } = params;
  const findings: RawFinding[] = [];

  // 1. Content-Security-Policy
  const csp = headerVal(headers, 'content-security-policy');
  if (!csp) {
    findings.push({
      check_id: 'HDR-001',
      module: 'SECURITY_HEADERS',
      title: 'Missing Content-Security-Policy Header',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'WARNING',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      technical_description:
        'Content-Security-Policy (CSP) is not set. While not a standalone vulnerability, CSP provides defense-in-depth against XSS and unauthorized resource loading.',
      evidence: { header: 'Content-Security-Policy', observed: null, expected: "default-src 'self'; object-src 'none'; ..." },
      affected_url: affectedUrl,
      remediation_summary:
        'Define a Content-Security-Policy tailored to your trusted scripts, styles, fonts, and API origins, starting in Report-Only mode before enforcing.',
      timestamp: now,
    });
  } else {
    const hasUnsafeInline = /script-src[^;]*'unsafe-inline'/i.test(csp);
    const hasUnsafeEval = /'unsafe-eval'/i.test(csp);
    if (hasUnsafeInline || hasUnsafeEval) {
      findings.push({
        check_id: 'HDR-001',
        module: 'SECURITY_HEADERS',
        title: 'Permissive Content-Security-Policy Directives',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'WARNING',
        severity: 'LOW',
        confidence: 'HIGH',
        technical_description: 'CSP is present but contains permissive keywords that weaken XSS protection.',
        evidence: {
          header: 'Content-Security-Policy',
          observed: csp.slice(0, 400),
          unsafeInline: hasUnsafeInline,
          unsafeEval: hasUnsafeEval,
        },
        affected_url: affectedUrl,
        remediation_summary: "Replace 'unsafe-inline' and 'unsafe-eval' with nonces or cryptographic hashes where practical.",
        timestamp: now,
      });
    } else {
      findings.push({
        check_id: 'HDR-001',
        module: 'SECURITY_HEADERS',
        title: 'Content-Security-Policy Header Configured',
        category: 'INFORMATIONAL_OBSERVATION',
        status: 'PASS',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        technical_description: 'A Content-Security-Policy header is present without unsafe-inline script or unsafe-eval directives.',
        evidence: { header: 'Content-Security-Policy', observed: csp.slice(0, 400) },
        affected_url: affectedUrl,
        remediation_summary: 'Review directives periodically as new third-party dependencies are added.',
        timestamp: now,
      });
    }
  }

  // 2. Strict-Transport-Security (only applicable over HTTPS)
  const hsts = headerVal(headers, 'strict-transport-security');
  if (isHttps) {
    if (!hsts) {
      findings.push({
        check_id: 'HDR-002',
        module: 'SECURITY_HEADERS',
        title: 'Missing Strict-Transport-Security (HSTS) Header',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'FAIL',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description:
          'HSTS instructs browsers to connect only via HTTPS, preventing protocol downgrade and cookie hijacking on repeat visits.',
        evidence: {
          header: 'Strict-Transport-Security',
          observed: null,
          expected: 'max-age=31536000; includeSubDomains',
        },
        affected_url: affectedUrl,
        remediation_summary:
          'Add Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming all subdomains support HTTPS.',
        timestamp: now,
      });
    } else {
      const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
      const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
      if (maxAge < 15552000) {
        findings.push({
          check_id: 'HDR-002',
          module: 'SECURITY_HEADERS',
          title: 'Short HSTS max-age Value',
          category: 'SECURITY_MISCONFIGURATION',
          status: 'WARNING',
          severity: 'LOW',
          confidence: 'HIGH',
          technical_description: `HSTS max-age is set to ${maxAge} seconds, below the recommended minimum of 15,552,000 seconds (6 months).`,
          evidence: { header: 'Strict-Transport-Security', observed: hsts, maxAge, expectedMin: 15552000 },
          affected_url: affectedUrl,
          remediation_summary: 'Increase max-age to at least 31536000 (1 year) once HTTPS stability is confirmed.',
          timestamp: now,
        });
      } else {
        findings.push({
          check_id: 'HDR-002',
          module: 'SECURITY_HEADERS',
          title: 'Strict-Transport-Security Properly Configured',
          category: 'INFORMATIONAL_OBSERVATION',
          status: 'PASS',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          technical_description: 'HSTS is enabled with a strong max-age duration.',
          evidence: { header: 'Strict-Transport-Security', observed: hsts, maxAge },
          affected_url: affectedUrl,
          remediation_summary: 'No action required.',
          timestamp: now,
        });
      }
    }
  } else {
    findings.push({
      check_id: 'HDR-002',
      module: 'SECURITY_HEADERS',
      title: 'HSTS Not Evaluated Over Plaintext HTTP',
      category: 'INCONCLUSIVE_RESULT',
      status: 'NOT_TESTED',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'Browsers ignore Strict-Transport-Security headers received over unencrypted HTTP.',
      evidence: { protocol: 'http:' },
      affected_url: affectedUrl,
      remediation_summary: 'Enable HTTPS and then configure the Strict-Transport-Security header.',
      timestamp: now,
    });
  }

  // 3. X-Content-Type-Options
  const xcto = headerVal(headers, 'x-content-type-options');
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    findings.push({
      check_id: 'HDR-003',
      module: 'SECURITY_HEADERS',
      title: 'Missing or Invalid X-Content-Type-Options Header',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description:
        'Without X-Content-Type-Options: nosniff, older browsers may MIME-sniff responses away from the declared Content-Type.',
      evidence: { header: 'X-Content-Type-Options', observed: xcto, expected: 'nosniff' },
      affected_url: affectedUrl,
      remediation_summary: 'Set X-Content-Type-Options: nosniff on all HTTP responses.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HDR-003',
      module: 'SECURITY_HEADERS',
      title: 'X-Content-Type-Options Set to nosniff',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'MIME-type sniffing protection is enabled.',
      evidence: { header: 'X-Content-Type-Options', observed: xcto },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 4. X-Frame-Options (or CSP frame-ancestors)
  const xfo = headerVal(headers, 'x-frame-options');
  const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  if (!xfo && !hasFrameAncestors) {
    findings.push({
      check_id: 'HDR-004',
      module: 'SECURITY_HEADERS',
      title: 'Missing Clickjacking Framing Protection',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description:
        'Neither X-Frame-Options nor CSP frame-ancestors is configured to restrict embedding this page inside external frames.',
      evidence: {
        header: 'X-Frame-Options / CSP frame-ancestors',
        observed: null,
        expected: "DENY, SAMEORIGIN, or CSP frame-ancestors 'self'",
      },
      affected_url: affectedUrl,
      remediation_summary: "Add Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or X-Frame-Options: SAMEORIGIN.",
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HDR-004',
      module: 'SECURITY_HEADERS',
      title: 'Clickjacking Framing Protection Configured',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'Framing restrictions are declared via X-Frame-Options or CSP frame-ancestors.',
      evidence: { xFrameOptions: xfo, hasCspFrameAncestors: hasFrameAncestors },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 5. Referrer-Policy
  const referrer = headerVal(headers, 'referrer-policy');
  const weakReferrers = ['unsafe-url', 'no-referrer-when-downgrade'];
  if (!referrer) {
    findings.push({
      check_id: 'HDR-005',
      module: 'SECURITY_HEADERS',
      title: 'Missing Referrer-Policy Header',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description:
        'Referrer-Policy is omitted. Setting an explicit policy prevents leaking sensitive URL path or query parameters to third-party sites.',
      evidence: { header: 'Referrer-Policy', observed: null, expected: 'strict-origin-when-cross-origin' },
      affected_url: affectedUrl,
      remediation_summary: 'Configure Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for sensitive pages).',
      timestamp: now,
    });
  } else if (weakReferrers.includes(referrer.toLowerCase())) {
    findings.push({
      check_id: 'HDR-005',
      module: 'SECURITY_HEADERS',
      title: 'Permissive Referrer-Policy Value',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description: `Referrer-Policy is set to "${referrer}", which may send full URLs to external origins.`,
      evidence: { header: 'Referrer-Policy', observed: referrer, expected: 'strict-origin-when-cross-origin' },
      affected_url: affectedUrl,
      remediation_summary: 'Tighten Referrer-Policy to strict-origin-when-cross-origin or same-origin.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HDR-005',
      module: 'SECURITY_HEADERS',
      title: 'Referrer-Policy Header Configured',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `Referrer-Policy is explicitly set to "${referrer}".`,
      evidence: { header: 'Referrer-Policy', observed: referrer },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  // 6. Permissions-Policy
  const permPolicy = headerVal(headers, 'permissions-policy');
  if (!permPolicy) {
    findings.push({
      check_id: 'HDR-006',
      module: 'SECURITY_HEADERS',
      title: 'Missing Permissions-Policy Header',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'WARNING',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description:
        'Permissions-Policy is absent. Defining it explicitly restricts browser features like camera, microphone, and geolocation.',
      evidence: { header: 'Permissions-Policy', observed: null, expected: 'camera=(), microphone=(), geolocation=()' },
      affected_url: affectedUrl,
      remediation_summary: 'Add a Permissions-Policy header disabling browser capabilities your site does not use.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'HDR-006',
      module: 'SECURITY_HEADERS',
      title: 'Permissions-Policy Header Configured',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'Browser feature permissions are explicitly declared.',
      evidence: { header: 'Permissions-Policy', observed: permPolicy.slice(0, 300) },
      affected_url: affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING');
  return {
    moduleName: 'SECURITY_HEADERS',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun: 6,
    summary: `Inspected 6 HTTP security headers (${findings.filter((f) => f.status === 'PASS').length} passing).`,
    findings,
  };
}
