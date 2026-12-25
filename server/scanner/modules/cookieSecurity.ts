import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

interface ParsedCookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
}

function parseSetCookie(raw: string): ParsedCookie {
  const parts = raw.split(';').map((p) => p.trim());
  const firstPair = parts[0] || '';
  const eqIdx = firstPair.indexOf('=');
  const name = eqIdx >= 0 ? firstPair.slice(0, eqIdx).trim() : firstPair.trim();

  let secure = false;
  let httpOnly = false;
  let sameSite: string | null = null;

  for (const attr of parts.slice(1)) {
    const lower = attr.toLowerCase();
    if (lower === 'secure') secure = true;
    else if (lower === 'httponly') httpOnly = true;
    else if (lower.startsWith('samesite=')) {
      sameSite = attr.slice(attr.indexOf('=') + 1).trim();
    }
  }

  return { name: name || '(unnamed)', secure, httpOnly, sameSite };
}

export function runCookieSecurityModule(params: {
  affectedUrl: string;
  rawSetCookies: string[];
  isHttps: boolean;
}): ModuleExecutionResult {
  const started = Date.now();
  const now = new Date().toISOString();
  const findings: RawFinding[] = [];
  const { rawSetCookies, affectedUrl, isHttps } = params;

  if (rawSetCookies.length === 0) {
    findings.push({
      check_id: 'CKI-001',
      module: 'COOKIE_SECURITY',
      title: 'No Cookies Set on Initial Response',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'The target root response did not emit any Set-Cookie headers.',
      evidence: { cookiesObserved: 0 },
      affected_url: affectedUrl,
      remediation_summary: 'When cookies are set on authenticated routes, ensure Secure, HttpOnly, and SameSite flags are applied.',
      timestamp: now,
    });

    return {
      moduleName: 'COOKIE_SECURITY',
      status: 'PASS',
      durationMs: Date.now() - started,
      checksRun: 1,
      summary: '0 Set-Cookie headers observed on landing response.',
      findings,
    };
  }

  const parsed = rawSetCookies.map(parseSetCookie);
  let idx = 1;
  for (const cookie of parsed) {
    const missing: string[] = [];
    if (isHttps && !cookie.secure) missing.push('Secure');
    if (!cookie.httpOnly) missing.push('HttpOnly');
    if (!cookie.sameSite) missing.push('SameSite');

    const unsafeSameSiteNone =
      cookie.sameSite?.toLowerCase() === 'none' && !cookie.secure;

    if (missing.length === 0 && !unsafeSameSiteNone) {
      findings.push({
        check_id: `CKI-${String(idx).padStart(3, '0')}`,
        module: 'COOKIE_SECURITY',
        title: `Cookie "${cookie.name}" Has Security Attributes`,
        category: 'INFORMATIONAL_OBSERVATION',
        status: 'PASS',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        technical_description: `Cookie "${cookie.name}" includes Secure, HttpOnly, and SameSite=${cookie.sameSite}.`,
        evidence: {
          cookieName: cookie.name,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
          sameSite: cookie.sameSite,
        },
        affected_url: affectedUrl,
        remediation_summary: 'No action required.',
        timestamp: now,
      });
    } else {
      const isLikelySession = /sess|sid|auth|token|jwt|csrf/i.test(cookie.name);
      const severity = unsafeSameSiteNone || (isLikelySession && (!cookie.secure || !cookie.httpOnly))
        ? 'MEDIUM'
        : 'LOW';

      findings.push({
        check_id: `CKI-${String(idx).padStart(3, '0')}`,
        module: 'COOKIE_SECURITY',
        title: `Cookie "${cookie.name}" Missing Security Attributes`,
        category: 'SECURITY_MISCONFIGURATION',
        status: severity === 'MEDIUM' ? 'FAIL' : 'WARNING',
        severity,
        confidence: 'HIGH',
        technical_description: `Cookie "${cookie.name}" is missing attribute(s): ${missing.join(', ')}${
          unsafeSameSiteNone ? ' (SameSite=None requires Secure)' : ''
        }.`,
        evidence: {
          cookieName: cookie.name,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
          sameSite: cookie.sameSite,
          missingAttributes: missing,
          expected: 'Secure; HttpOnly; SameSite=Lax (or Strict)',
        },
        affected_url: affectedUrl,
        remediation_summary:
          'Set Secure, HttpOnly (unless client JS legitimately requires access), and SameSite=Lax or Strict on cookies.',
        timestamp: now,
      });
    }
    idx += 1;
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING');
  return {
    moduleName: 'COOKIE_SECURITY',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun: parsed.length,
    summary: `Inspected ${parsed.length} Set-Cookie header(s) (values never stored).`,
    findings,
  };
}
