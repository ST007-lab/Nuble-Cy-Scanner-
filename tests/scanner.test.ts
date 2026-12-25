import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import { generateFindingExplanations } from '../server/ai/geminiExplainer.ts';
import { getDb } from '../server/db/sqlite.ts';
import { generateSecurityReportPdf } from '../server/reports/pdfGenerator.ts';
import { runAdditionalConfigModule } from '../server/scanner/modules/additionalConfig.ts';
import { runCookieSecurityModule } from '../server/scanner/modules/cookieSecurity.ts';
import { runHttpConfigModule } from '../server/scanner/modules/httpConfig.ts';
import { runMixedContentModule } from '../server/scanner/modules/mixedContent.ts';
import { runPublicExposureModule } from '../server/scanner/modules/publicExposure.ts';
import { runSecurityHeadersModule } from '../server/scanner/modules/securityHeaders.ts';
import { calculateSecurityScore } from '../server/scanner/scoring.ts';
import { createSession, getUserByToken, hashPassword, verifyPassword } from '../server/security/auth.ts';
import { safeHttpRequest } from '../server/security/httpClient.ts';
import {
  isBlockedIp,
  isWithinAuthorizedScope,
  validateTargetUrl,
} from '../server/security/ssrf.ts';

let server: http.Server;
let baseUrl = '';

before(async () => {
  // Controlled local test fixture server (never hits third-party public sites)
  server = http.createServer((req, res) => {
    const url = req.url || '/';
    if (url === '/redir-out') {
      res.writeHead(302, { Location: 'https://evil.example.org/steal' });
      res.end();
      return;
    }
    if (url === '/slow') {
      setTimeout(() => {
        res.writeHead(200);
        res.end('too late');
      }, 2500);
      return;
    }
    if (url === '/.well-known/security.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Contact: security@test.local');
      return;
    }
    if (url === '/.env') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      // Never returns real secrets — indicator only for HEAD check test
      res.end();
      return;
    }
    if (url === '/robots.txt') {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html',
      Server: 'nginx/1.20.1',
      'X-Powered-By': 'Express',
      'Set-Cookie': 'sessionid=placeholder; Path=/',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Credentials': 'true',
    });
    res.end(
      '<html><head><title>Fixture</title></head><body><script src="http://cdn.example.com/app.js"></script><img src="http://cdn.example.com/pic.png" /><form action="http://example.com/submit"></form></body></html>'
    );
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (addr && typeof addr === 'object') {
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('SSRF & URL Validation', () => {
  it('accepts valid public HTTPS and HTTP URLs', () => {
    const res = validateTargetUrl('https://example.com');
    assert.equal(res.valid, true);
    assert.equal(res.hostname, 'example.com');

    const bare = validateTargetUrl('nublixtech.com');
    assert.equal(bare.valid, true);
    assert.equal(bare.normalizedUrl, 'https://nublixtech.com');
  });

  it('rejects invalid schemes, credentials, non-web ports, localhost, and private IPs', () => {
    assert.equal(validateTargetUrl('ftp://example.com').valid, false);
    assert.equal(validateTargetUrl('https://user:pass@example.com').valid, false);
    assert.equal(validateTargetUrl('https://example.com:8080').valid, false);
    assert.equal(validateTargetUrl('http://localhost').valid, false);
    assert.equal(validateTargetUrl('http://127.0.0.1').valid, false);
    assert.equal(validateTargetUrl('http://169.254.169.254/latest/meta-data/').valid, false);
    assert.equal(validateTargetUrl('http://10.0.0.1').valid, false);
    assert.equal(validateTargetUrl('http://192.168.1.10').valid, false);
    assert.equal(validateTargetUrl('http://172.16.0.5').valid, false);
    assert.equal(validateTargetUrl('http://[::1]/').valid, false);
  });

  it('blocks private/reserved IPv4 and IPv6 addresses', () => {
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('10.20.30.40'), true);
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('192.168.0.1'), true);
    assert.equal(isBlockedIp('100.64.0.1'), true);
    assert.equal(isBlockedIp('::1'), true);
    assert.equal(isBlockedIp('fc00::1'), true);
    assert.equal(isBlockedIp('fe80::1'), true);
    assert.equal(isBlockedIp('::ffff:127.0.0.1'), true);
    assert.equal(isBlockedIp('93.184.216.34'), false);
  });

  it('enforces redirect scope validation', () => {
    assert.equal(isWithinAuthorizedScope('example.com', 'example.com'), true);
    assert.equal(isWithinAuthorizedScope('www.example.com', 'example.com'), true);
    assert.equal(isWithinAuthorizedScope('evil.example.org', 'example.com'), false);
    assert.equal(isWithinAuthorizedScope('sub.evil.com', 'example.com'), false);
  });

  it('blocks out-of-scope redirect on controlled local test server', async () => {
    await assert.rejects(
      () =>
        safeHttpRequest(`${baseUrl}/redir-out`, {
          authorizedHostname: '127.0.0.1',
          __testAllowLoopback: true,
        }),
      /Redirect out of authorized scope blocked/i
    );
  });

  it('enforces request timeout on slow endpoints', async () => {
    await assert.rejects(
      () =>
        safeHttpRequest(`${baseUrl}/slow`, {
          timeoutMs: 250,
          __testAllowLoopback: true,
        }),
      /timed out/i
    );
  });
});

describe('Deterministic Scanner Modules', () => {
  it('detects missing security headers over HTTPS', () => {
    const mod = runSecurityHeadersModule({
      affectedUrl: 'https://example.com',
      headers: {},
      isHttps: true,
    });
    assert.equal(mod.status, 'FAIL');
    assert.ok(mod.findings.some((f) => f.check_id === 'HDR-002' && f.status === 'FAIL'));
    assert.ok(mod.findings.some((f) => f.check_id === 'HDR-003' && f.status === 'FAIL'));
  });

  it('detects missing cookie security attributes', () => {
    const mod = runCookieSecurityModule({
      affectedUrl: 'https://example.com',
      rawSetCookies: ['sessionid=abc; Path=/'],
      isHttps: true,
    });
    assert.equal(mod.status, 'FAIL');
    assert.equal(mod.findings[0].severity, 'MEDIUM');
  });

  it('detects mixed content and insecure form actions', () => {
    const mod = runMixedContentModule({
      affectedUrl: 'https://example.com',
      html: '<script src="http://cdn.example.com/a.js"></script><img src="http://img.example.com/x.png"><form action="http://example.com/login"></form>',
      isHttps: true,
    });
    assert.equal(mod.status, 'FAIL');
    assert.ok(mod.findings.some((f) => f.check_id === 'MXC-001' && f.status === 'FAIL'));
    assert.ok(mod.findings.some((f) => f.check_id === 'MXC-003' && f.status === 'FAIL'));
  });

  it('runs HTTP config, additional config, and HEAD-only public exposure against local fixture', async () => {
    const res = await safeHttpRequest(baseUrl, { __testAllowLoopback: true });
    const httpMod = runHttpConfigModule({ response: res });
    assert.ok(httpMod.findings.some((f) => f.check_id === 'HTTP-002' && f.status === 'WARNING'));
    assert.ok(httpMod.findings.some((f) => f.check_id === 'HTTP-003' && f.status === 'WARNING'));

    const addMod = runAdditionalConfigModule({
      affectedUrl: res.url,
      hostname: '127.0.0.1',
      headers: res.headers,
      html: res.body,
    });
    assert.ok(addMod.findings.some((f) => f.check_id === 'CFG-001' && f.status === 'FAIL'));

    const expMod = await runPublicExposureModule({
      baseUrl,
      hostname: '127.0.0.1',
      landingBody: res.body,
      __testAllowLoopback: true,
    });
    const envFinding = expMod.findings.find((f) => f.check_id === 'EXP-004');
    assert.equal(envFinding?.status, 'FAIL');
    assert.equal(envFinding?.evidence.contentDownloaded, false);
  });

  it('excludes ERROR and NOT_TESTED modules from PASS coverage in scoring', () => {
    const score = calculateSecurityScore(
      [
        { moduleName: 'M1', status: 'PASS', durationMs: 10, checksRun: 1, summary: 'ok', findings: [] },
        { moduleName: 'M2', status: 'ERROR', durationMs: 10, checksRun: 0, summary: 'err', findings: [] },
      ],
      []
    );
    assert.equal(score.testedModules, 1);
    assert.equal(score.totalModules, 2);
    assert.equal(score.coveragePercent, 50);
  });
});

describe('Gemini Failure Handling & PDF Generation', () => {
  it('fails gracefully without fabricating findings when Gemini API key is absent', async () => {
    const prevKey = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    try {
      const res = await generateFindingExplanations({
        hostname: 'example.com',
        findings: [
          {
            check_id: 'HDR-003',
            module: 'SECURITY_HEADERS',
            title: 'Missing X-Content-Type-Options',
            category: 'SECURITY_MISCONFIGURATION',
            status: 'FAIL',
            severity: 'LOW',
            confidence: 'HIGH',
            technical_description: 'Missing nosniff header.',
            evidence: { observed: null, expected: 'nosniff' },
            affected_url: 'https://example.com',
            remediation_summary: 'Add nosniff.',
            timestamp: new Date().toISOString(),
          },
        ],
      });
      assert.equal(res.available, false);
      assert.equal(Object.keys(res.explanations).length, 0);
      assert.ok(res.notice && res.notice.length > 10);
    } finally {
      if (prevKey !== undefined) process.env.GEMINI_API_KEY = prevKey;
    }
  });

  it('generates a valid PDF report buffer with required disclaimer', async () => {
    const buf = await generateSecurityReportPdf({
      scanId: 'scn_test_001',
      hostname: 'example.com',
      targetUrl: 'https://example.com',
      verifiedAt: new Date().toISOString(),
      verificationMethod: 'DNS_TXT',
      assessmentDate: new Date().toISOString(),
      status: 'COMPLETED',
      score: {
        overallScore: 84,
        coveragePercent: 100,
        testedModules: 9,
        totalModules: 9,
        deductions: [],
        severityCounts: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 2, INFORMATIONAL: 4 },
        formulaDescription: 'Test formula',
      },
      aiNotice: null,
      findings: [
        {
          check_id: 'HDR-003',
          module: 'SECURITY_HEADERS',
          title: 'Missing X-Content-Type-Options',
          category: 'SECURITY_MISCONFIGURATION',
          status: 'FAIL',
          severity: 'LOW',
          confidence: 'HIGH',
          workflow_state: 'OPEN',
          technical_description: 'Header not returned.',
          evidence: { observed: null, expected: 'nosniff' },
          affected_url: 'https://example.com',
          remediation_summary: 'Set X-Content-Type-Options: nosniff.',
          ai_explanation: null,
        },
      ],
    });
    assert.ok(buf.length > 1000);
    assert.equal(buf.subarray(0, 5).toString('utf8'), '%PDF-');
  });
});

describe('Authentication & Session Verification', () => {
  it('hashes passwords securely with scrypt and verifies timing-safely', () => {
    const hash = hashPassword('StrongPass!2026');
    assert.ok(hash.includes(':'));
    assert.equal(verifyPassword('StrongPass!2026', hash), true);
    assert.equal(verifyPassword('WrongPass', hash), false);
  });

  it('creates and validates bearer session tokens in SQLite', () => {
    const db = getDb();
    const uid = `usr_test_${Date.now()}`;
    db.prepare(
      `INSERT INTO users (id, email, full_name, password_hash, role, is_active, created_at)
       VALUES (?, ?, ?, ?, 'USER', 1, ?)`
    ).run(uid, `${uid}@test.local`, 'Test User', hashPassword('TestPass123!'), new Date().toISOString());
    const { token } = createSession(uid);
    const loaded = getUserByToken(token);
    assert.equal(loaded?.id, uid);
    assert.equal(loaded?.role, 'USER');
    db.prepare(`DELETE FROM users WHERE id = ?`).run(uid);
  });
});
