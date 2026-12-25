import dns from 'node:dns/promises';
import { safeHttpRequest } from '../security/httpClient.ts';
import { resolveAndValidateHost } from '../security/ssrf.ts';
import type { VerificationMethod } from '../types.ts';

export interface VerificationCheckResult {
  verified: boolean;
  method: VerificationMethod;
  attemptedTarget: string;
  details: string;
}

export async function verifyDomainOwnership(params: {
  hostname: string;
  token: string;
  method: VerificationMethod;
}): Promise<VerificationCheckResult> {
  const { hostname, token, method } = params;
  const expectedRecord = `nuble-verify=${token}`;

  if (method === 'DNS_TXT') {
    const candidates = [`_nuble-verify.${hostname}`, hostname];
    const observedAll: string[] = [];

    for (const target of candidates) {
      try {
        const txtRecords = await Promise.race([
          dns.resolveTxt(target),
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error('DNS TXT query timed out.')), 5000)
          ),
        ]);
        const flattened = txtRecords.map((chunks) => chunks.join('').trim());
        observedAll.push(...flattened);
        if (flattened.some((rec) => rec === expectedRecord || rec.includes(expectedRecord))) {
          return {
            verified: true,
            method,
            attemptedTarget: target,
            details: `Verified via DNS TXT record on ${target}.`,
          };
        }
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (target === candidates[0] && (code === 'ENOTFOUND' || code === 'ENODATA')) {
          continue;
        }
      }
    }

    return {
      verified: false,
      method,
      attemptedTarget: `_nuble-verify.${hostname}`,
      details:
        observedAll.length > 0
          ? `Expected TXT record "${expectedRecord}" was not found. DNS propagation may still be in progress.`
          : `No matching TXT record found at _nuble-verify.${hostname} or ${hostname}. Confirm the record is published and propagated.`,
    };
  }

  // Verification file method: /.well-known/nuble-verification.txt
  try {
    await resolveAndValidateHost(hostname, 5000);
  } catch (err) {
    return {
      verified: false,
      method,
      attemptedTarget: `https://${hostname}/.well-known/nuble-verification.txt`,
      details: err instanceof Error ? err.message : 'Hostname failed security validation.',
    };
  }

  const urlsToTry = [
    `https://${hostname}/.well-known/nuble-verification.txt`,
    `http://${hostname}/.well-known/nuble-verification.txt`,
  ];

  const errors: string[] = [];
  for (const url of urlsToTry) {
    try {
      const res = await safeHttpRequest(url, {
        method: 'GET',
        timeoutMs: 6000,
        maxBytes: 4096,
        followRedirects: true,
        maxRedirects: 3,
        authorizedHostname: hostname,
      });
      if (res.statusCode >= 200 && res.statusCode < 300) {
        const body = res.body.trim();
        if (body === expectedRecord || body === token || body.includes(expectedRecord)) {
          return {
            verified: true,
            method,
            attemptedTarget: url,
            details: `Verified via file hosted at ${url}.`,
          };
        }
        errors.push(`${url} responded with HTTP ${res.statusCode} but file contents did not match the verification token.`);
      } else {
        errors.push(`${url} responded with HTTP ${res.statusCode}.`);
      }
    } catch (err) {
      errors.push(`${url}: ${err instanceof Error ? err.message : 'Connection failed.'}`);
    }
  }

  return {
    verified: false,
    method,
    attemptedTarget: urlsToTry[0],
    details: errors.join(' ') || 'Verification file could not be retrieved.',
  };
}
