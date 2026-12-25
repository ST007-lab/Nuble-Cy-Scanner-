import tls from 'node:tls';
import { config } from '../../config.ts';
import { safeHttpRequest } from '../../security/httpClient.ts';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

interface TlsProbeData {
  protocol: string | null;
  cipherName: string | null;
  authorized: boolean;
  authorizationError: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysUntilExpiry: number | null;
  subjectCN: string | null;
  issuerO: string | null;
  issuerCN: string | null;
  subjectAltNames: string[];
  chainDepth: number;
}

function inspectTlsCertificate(params: {
  hostname: string;
  pinnedIp: string;
  port: number;
  timeoutMs: number;
  usePinnedIp: boolean;
}): Promise<TlsProbeData> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: params.usePinnedIp ? params.pinnedIp : params.hostname,
        port: params.port,
        servername: params.hostname,
        rejectUnauthorized: false, // We inspect invalid/self-signed certs explicitly instead of crashing
        timeout: params.timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const authorized = socket.authorized;
          const authError = socket.authorizationError
            ? String(socket.authorizationError)
            : null;

          let chainDepth = 0;
          let cursor: tls.DetailedPeerCertificate | undefined = cert;
          const seen = new Set<string>();
          while (cursor && cursor.fingerprint && !seen.has(cursor.fingerprint)) {
            seen.add(cursor.fingerprint);
            chainDepth += 1;
            if (cursor.issuerCertificate && cursor.issuerCertificate !== cursor) {
              cursor = cursor.issuerCertificate;
            } else {
              break;
            }
          }

          const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
          const daysUntilExpiry =
            validTo && !Number.isNaN(validTo.getTime())
              ? Math.floor((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
              : null;

          const sanRaw = cert?.subjectaltname || '';
          const subjectAltNames = sanRaw
            .split(',')
            .map((s) => s.trim())
            .filter((s) => s.startsWith('DNS:'))
            .map((s) => s.slice(4));

          const data: TlsProbeData = {
            protocol: protocol || null,
            cipherName: cipher?.name || null,
            authorized,
            authorizationError: authError,
            validFrom: cert?.valid_from ? new Date(cert.valid_from).toISOString() : null,
            validTo: validTo && !Number.isNaN(validTo.getTime()) ? validTo.toISOString() : null,
            daysUntilExpiry,
            subjectCN: typeof cert?.subject?.CN === 'string' ? cert.subject.CN : null,
            issuerO: typeof cert?.issuer?.O === 'string' ? cert.issuer.O : null,
            issuerCN: typeof cert?.issuer?.CN === 'string' ? cert.issuer.CN : null,
            subjectAltNames,
            chainDepth,
          };

          socket.end();
          resolve(data);
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error(`TLS handshake timed out after ${params.timeoutMs}ms.`));
    });

    socket.on('error', (err) => {
      socket.destroy();
      reject(err);
    });
  });
}

export async function runHttpsTlsModule(params: {
  hostname: string;
  pinnedIp: string;
  httpsPort?: number;
  httpPort?: number;
  signal?: AbortSignal;
  __testAllowLoopback?: boolean;
}): Promise<ModuleExecutionResult> {
  const started = Date.now();
  const findings: RawFinding[] = [];
  const now = new Date().toISOString();
  const httpsPort = params.httpsPort ?? 443;
  const httpPort = params.httpPort ?? 80;
  const httpsUrl = httpsPort === 443 ? `https://${params.hostname}` : `https://${params.hostname}:${httpsPort}`;
  const httpUrl = httpPort === 80 ? `http://${params.hostname}` : `http://${params.hostname}:${httpPort}`;
  let checksRun = 0;

  // 1. Check HTTP-to-HTTPS redirect
  checksRun += 1;
  try {
    const httpRes = await safeHttpRequest(httpUrl, {
      method: 'HEAD',
      timeoutMs: config.scanner.requestTimeoutMs,
      followRedirects: false,
      authorizedHostname: params.hostname,
      signal: params.signal,
      __testAllowLoopback: params.__testAllowLoopback,
    });
    const loc = typeof httpRes.headers.location === 'string' ? httpRes.headers.location : '';
    const redirectsToHttps =
      httpRes.statusCode >= 300 && httpRes.statusCode < 400 && loc.toLowerCase().startsWith('https://');

    if (redirectsToHttps) {
      findings.push({
        check_id: 'TLS-001',
        module: 'HTTPS_TLS',
        title: 'HTTP Traffic Redirects to HTTPS',
        category: 'INFORMATIONAL_OBSERVATION',
        status: 'PASS',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        technical_description: 'Plaintext HTTP requests are redirected to HTTPS.',
        evidence: { statusCode: httpRes.statusCode, location: loc },
        affected_url: httpUrl,
        remediation_summary: 'No action required. Continue enforcing permanent redirects (301/308) to HTTPS.',
        timestamp: now,
      });
    } else if (httpRes.statusCode >= 200 && httpRes.statusCode < 300) {
      findings.push({
        check_id: 'TLS-001',
        module: 'HTTPS_TLS',
        title: 'HTTP Does Not Redirect to HTTPS',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'FAIL',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description: 'The server serves content over unencrypted HTTP without redirecting visitors to HTTPS.',
        evidence: { statusCode: httpRes.statusCode, location: loc || null, expected: '301/308 redirect to https://' },
        affected_url: httpUrl,
        remediation_summary: 'Configure the web server or edge proxy to redirect all port 80 requests to HTTPS with HTTP 301 or 308.',
        timestamp: now,
      });
    } else {
      findings.push({
        check_id: 'TLS-001',
        module: 'HTTPS_TLS',
        title: 'Non-HTTPS Redirect Behavior Detected',
        category: 'INCONCLUSIVE_RESULT',
        status: 'WARNING',
        severity: 'LOW',
        confidence: 'MEDIUM',
        technical_description: 'HTTP responded with a non-standard status or redirect not targeting HTTPS.',
        evidence: { statusCode: httpRes.statusCode, location: loc || null },
        affected_url: httpUrl,
        remediation_summary: 'Ensure port 80 redirects directly to https:// for the canonical domain.',
        timestamp: now,
      });
    }
  } catch (err) {
    findings.push({
      check_id: 'TLS-001',
      module: 'HTTPS_TLS',
      title: 'HTTP Redirect Check Inconclusive',
      category: 'INCONCLUSIVE_RESULT',
      status: 'ERROR',
      severity: 'INFORMATIONAL',
      confidence: 'LOW',
      technical_description: 'Unable to connect to HTTP endpoint to verify redirect behavior (port 80 may be closed).',
      evidence: { error: err instanceof Error ? err.message : 'Connection failed' },
      affected_url: httpUrl,
      remediation_summary: 'Confirm whether port 80 is intentionally closed or should redirect users to HTTPS.',
      timestamp: now,
    });
  }

  // 2. Inspect TLS certificate & handshake
  let tlsData: TlsProbeData | null = null;
  try {
    tlsData = await inspectTlsCertificate({
      hostname: params.hostname,
      pinnedIp: params.pinnedIp,
      port: httpsPort,
      timeoutMs: config.scanner.tlsTimeoutMs,
      usePinnedIp: !params.__testAllowLoopback,
    });
  } catch (err) {
    findings.push({
      check_id: 'TLS-002',
      module: 'HTTPS_TLS',
      title: 'HTTPS Endpoint Unreachable or TLS Handshake Failed',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'HIGH',
      confidence: 'HIGH',
      technical_description: 'Could not establish a TLS connection on the HTTPS endpoint.',
      evidence: { error: err instanceof Error ? err.message : 'TLS handshake error' },
      affected_url: httpsUrl,
      remediation_summary: 'Verify that HTTPS is enabled on port 443 with a valid certificate and reachable firewall rules.',
      timestamp: now,
    });

    return {
      moduleName: 'HTTPS_TLS',
      status: 'FAIL',
      durationMs: Date.now() - started,
      checksRun: checksRun + 1,
      summary: 'HTTPS/TLS handshake failed.',
      findings,
    };
  }

  // 2a. Certificate validity & hostname match
  checksRun += 1;
  if (tlsData.authorized) {
    findings.push({
      check_id: 'TLS-002',
      module: 'HTTPS_TLS',
      title: 'Valid TLS Certificate and Hostname Match',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'The server presented a trusted TLS certificate matching the target hostname.',
      evidence: {
        subjectCN: tlsData.subjectCN,
        issuer: tlsData.issuerO || tlsData.issuerCN,
        chainDepth: tlsData.chainDepth,
        subjectAltNamesCount: tlsData.subjectAltNames.length,
      },
      affected_url: httpsUrl,
      remediation_summary: 'No action required. Maintain automated certificate renewal.',
      timestamp: now,
    });
  } else {
    const authErr = tlsData.authorizationError || 'UNKNOWN_TLS_ERROR';
    const isHostnameMismatch = /ALTNAME|HOSTNAME/i.test(authErr);
    findings.push({
      check_id: 'TLS-002',
      module: 'HTTPS_TLS',
      title: isHostnameMismatch ? 'TLS Certificate Hostname Mismatch' : 'Untrusted or Invalid TLS Certificate',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'HIGH',
      confidence: 'HIGH',
      technical_description: `Node.js TLS trust verification rejected the certificate: ${authErr}.`,
      evidence: {
        authorizationError: authErr,
        subjectCN: tlsData.subjectCN,
        subjectAltNames: tlsData.subjectAltNames.slice(0, 10),
        issuer: tlsData.issuerO || tlsData.issuerCN,
        chainDepth: tlsData.chainDepth,
      },
      affected_url: httpsUrl,
      remediation_summary:
        'Install a CA-signed TLS certificate covering the exact hostname and include the full intermediate certificate chain.',
      timestamp: now,
    });
  }

  // 2b. Certificate expiration
  checksRun += 1;
  if (tlsData.daysUntilExpiry === null) {
    findings.push({
      check_id: 'TLS-003',
      module: 'HTTPS_TLS',
      title: 'Certificate Expiration Could Not Be Read',
      category: 'INCONCLUSIVE_RESULT',
      status: 'ERROR',
      severity: 'LOW',
      confidence: 'LOW',
      technical_description: 'The TLS certificate did not expose a parseable valid_to timestamp.',
      evidence: { validTo: tlsData.validTo },
      affected_url: httpsUrl,
      remediation_summary: 'Verify certificate validity dates using openssl or your TLS provider dashboard.',
      timestamp: now,
    });
  } else if (tlsData.daysUntilExpiry < 0) {
    findings.push({
      check_id: 'TLS-003',
      module: 'HTTPS_TLS',
      title: 'TLS Certificate Has Expired',
      category: 'CONFIRMED_VULNERABILITY',
      status: 'FAIL',
      severity: 'HIGH',
      confidence: 'HIGH',
      technical_description: `The certificate expired ${Math.abs(tlsData.daysUntilExpiry)} day(s) ago.`,
      evidence: { validTo: tlsData.validTo, daysUntilExpiry: tlsData.daysUntilExpiry },
      affected_url: httpsUrl,
      remediation_summary: 'Renew and deploy a valid TLS certificate immediately and configure automated renewal monitoring.',
      timestamp: now,
    });
  } else if (tlsData.daysUntilExpiry <= 21) {
    findings.push({
      check_id: 'TLS-003',
      module: 'HTTPS_TLS',
      title: 'TLS Certificate Expiring Soon',
      category: 'POTENTIAL_RISK',
      status: 'WARNING',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      technical_description: `The certificate will expire in ${tlsData.daysUntilExpiry} day(s).`,
      evidence: { validTo: tlsData.validTo, daysUntilExpiry: tlsData.daysUntilExpiry },
      affected_url: httpsUrl,
      remediation_summary: 'Renew the certificate before expiration to avoid browser warnings and service disruption.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'TLS-003',
      module: 'HTTPS_TLS',
      title: 'TLS Certificate Expiration Healthy',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `Certificate remains valid for ${tlsData.daysUntilExpiry} day(s).`,
      evidence: { validTo: tlsData.validTo, daysUntilExpiry: tlsData.daysUntilExpiry },
      affected_url: httpsUrl,
      remediation_summary: 'No immediate action required. Keep automated renewal active.',
      timestamp: now,
    });
  }

  // 2c. TLS protocol version
  checksRun += 1;
  const proto = tlsData.protocol || 'UNKNOWN';
  const legacyProto = proto === 'TLSv1' || proto === 'TLSv1.1' || proto.startsWith('SSL');
  if (legacyProto) {
    findings.push({
      check_id: 'TLS-004',
      module: 'HTTPS_TLS',
      title: 'Deprecated TLS Protocol Negotiated',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'HIGH',
      confidence: 'HIGH',
      technical_description: `The server negotiated deprecated protocol ${proto}.`,
      evidence: { negotiatedProtocol: proto, cipher: tlsData.cipherName, expected: 'TLSv1.2 or TLSv1.3' },
      affected_url: httpsUrl,
      remediation_summary: 'Disable SSLv3, TLS 1.0, and TLS 1.1. Enforce TLS 1.2 (modern ciphers) and TLS 1.3.',
      timestamp: now,
    });
  } else if (proto === 'TLSv1.2' || proto === 'TLSv1.3') {
    findings.push({
      check_id: 'TLS-004',
      module: 'HTTPS_TLS',
      title: 'Modern TLS Protocol Active',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: `Negotiated ${proto} with cipher ${tlsData.cipherName || 'unknown'}.`,
      evidence: { negotiatedProtocol: proto, cipher: tlsData.cipherName },
      affected_url: httpsUrl,
      remediation_summary: 'No action required. Prefer TLS 1.3 where supported by clients.',
      timestamp: now,
    });
  }

  // 2d. Weak cipher indicators
  checksRun += 1;
  const weakCipherMatch = tlsData.cipherName && /(RC4|DES|3DES|NULL|EXPORT|MD5|ANON)/i.test(tlsData.cipherName);
  if (weakCipherMatch) {
    findings.push({
      check_id: 'TLS-005',
      module: 'HTTPS_TLS',
      title: 'Weak TLS Cipher Suite Negotiated',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      technical_description: `The server negotiated a legacy/weak cipher suite: ${tlsData.cipherName}.`,
      evidence: { cipher: tlsData.cipherName, protocol: proto },
      affected_url: httpsUrl,
      remediation_summary: 'Restrict TLS cipher suites to AEAD ciphers (AES-GCM, CHACHA20-POLY1305) with forward secrecy.',
      timestamp: now,
    });
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING' || f.status === 'ERROR');
  return {
    moduleName: 'HTTPS_TLS',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun,
    summary: `Negotiated ${proto}${tlsData.daysUntilExpiry !== null ? `, cert expires in ${tlsData.daysUntilExpiry}d` : ''}.`,
    findings,
    metadata: { tls: tlsData },
  };
}
