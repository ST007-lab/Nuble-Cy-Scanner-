import http from 'node:http';
import https from 'node:https';
import type { IncomingHttpHeaders } from 'node:http';
import { config } from '../config.ts';
import { isWithinAuthorizedScope, resolveAndValidateHost, validateTargetUrl } from './ssrf.ts';

export interface SafeHttpResponse {
  url: string;
  statusCode: number;
  headers: IncomingHttpHeaders;
  rawSetCookies: string[];
  body: string;
  byteLength: number;
  truncated: boolean;
  redirectChain: Array<{ from: string; to: string; statusCode: number }>;
  pinnedIp: string;
}

export interface SafeRequestOptions {
  method?: 'GET' | 'HEAD' | 'OPTIONS';
  timeoutMs?: number;
  maxBytes?: number;
  followRedirects?: boolean;
  maxRedirects?: number;
  authorizedHostname?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Internal flag ONLY for unit tests targeting a loopback controlled test server */
  __testAllowLoopback?: boolean;
  readBody?: boolean;
}

export async function safeHttpRequest(
  targetUrl: string,
  options: SafeRequestOptions = {}
): Promise<SafeHttpResponse> {
  const method = options.method || 'GET';
  const timeoutMs = options.timeoutMs ?? config.scanner.requestTimeoutMs;
  const maxBytes = options.maxBytes ?? config.scanner.maxResponseBytes;
  const followRedirects = options.followRedirects ?? true;
  const maxRedirects = options.maxRedirects ?? config.scanner.maxRedirects;
  const readBody = options.readBody ?? method !== 'HEAD';

  let currentUrl = targetUrl;
  const redirectChain: Array<{ from: string; to: string; statusCode: number }> = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (options.signal?.aborted) {
      throw new Error('Request cancelled.');
    }

    const parsed = new URL(currentUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Disallowed redirect scheme: ${parsed.protocol}`);
    }

    let pinnedAddress = parsed.hostname;
    let pinnedFamily: 4 | 6 = 4;

    if (!options.__testAllowLoopback) {
      const validation = validateTargetUrl(currentUrl);
      if (!validation.valid || !validation.hostname) {
        throw new Error(validation.error || 'Target URL rejected by security policy.');
      }
      if (options.authorizedHostname && !isWithinAuthorizedScope(validation.hostname, options.authorizedHostname)) {
        throw new Error(
          `Redirect out of authorized scope blocked: ${validation.hostname} is outside ${options.authorizedHostname}.`
        );
      }
      const resolved = await resolveAndValidateHost(validation.hostname, config.scanner.dnsTimeoutMs);
      pinnedAddress = resolved.pinnedAddress;
      pinnedFamily = resolved.pinnedFamily;
    } else if (options.authorizedHostname && !isWithinAuthorizedScope(parsed.hostname, options.authorizedHostname)) {
      throw new Error(
        `Redirect out of authorized scope blocked: ${parsed.hostname} is outside ${options.authorizedHostname}.`
      );
    }

    const result = await singleHopRequest({
      url: parsed,
      method,
      timeoutMs,
      maxBytes,
      readBody,
      pinnedAddress,
      pinnedFamily,
      usePinnedLookup: !options.__testAllowLoopback,
      headers: options.headers,
      signal: options.signal,
    });

    const isRedirect =
      result.statusCode >= 300 &&
      result.statusCode < 400 &&
      typeof result.headers.location === 'string';

    if (followRedirects && isRedirect && hop < maxRedirects) {
      const location = result.headers.location!;
      const nextUrl = new URL(location, currentUrl).toString();
      redirectChain.push({
        from: currentUrl,
        to: nextUrl,
        statusCode: result.statusCode,
      });
      currentUrl = nextUrl;
      continue;
    }

    return {
      url: currentUrl,
      statusCode: result.statusCode,
      headers: result.headers,
      rawSetCookies: result.rawSetCookies,
      body: result.body,
      byteLength: result.byteLength,
      truncated: result.truncated,
      redirectChain,
      pinnedIp: pinnedAddress,
    };
  }

  throw new Error(`Exceeded maximum redirects (${maxRedirects}).`);
}

function singleHopRequest(params: {
  url: URL;
  method: string;
  timeoutMs: number;
  maxBytes: number;
  readBody: boolean;
  pinnedAddress: string;
  pinnedFamily: 4 | 6;
  usePinnedLookup: boolean;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}): Promise<{
  statusCode: number;
  headers: IncomingHttpHeaders;
  rawSetCookies: string[];
  body: string;
  byteLength: number;
  truncated: boolean;
}> {
  return new Promise((resolve, reject) => {
    const isHttps = params.url.protocol === 'https:';
    const lib = isHttps ? https : http;

    const reqOptions: https.RequestOptions = {
      protocol: params.url.protocol,
      hostname: params.url.hostname,
      port: params.url.port ? Number(params.url.port) : isHttps ? 443 : 80,
      path: `${params.url.pathname}${params.url.search}`,
      method: params.method,
      timeout: params.timeoutMs,
      rejectUnauthorized: true,
      headers: {
        'User-Agent': config.scanner.userAgent,
        Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5',
        'Accept-Encoding': 'identity',
        Connection: 'close',
        ...(params.headers || {}),
      },
      // Pin the already-validated DNS IP to defeat DNS rebinding TOCTOU attacks
      ...(params.usePinnedLookup
        ? {
            lookup: (_hostname, _opts, cb) => {
              cb(null, params.pinnedAddress, params.pinnedFamily);
            },
          }
        : {}),
      ...(isHttps ? { servername: params.url.hostname } : {}),
    };

    const req = lib.request(reqOptions, (res) => {
      const statusCode = res.statusCode || 0;
      const setCookieHeader = res.headers['set-cookie'];
      const rawSetCookies = Array.isArray(setCookieHeader)
        ? setCookieHeader
        : setCookieHeader
          ? [setCookieHeader]
          : [];

      if (!params.readBody || params.method === 'HEAD') {
        res.resume();
        resolve({
          statusCode,
          headers: res.headers,
          rawSetCookies,
          body: '',
          byteLength: 0,
          truncated: false,
        });
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      let truncated = false;

      res.on('data', (chunk: Buffer) => {
        if (total + chunk.length > params.maxBytes) {
          const remaining = params.maxBytes - total;
          if (remaining > 0) {
            chunks.push(chunk.subarray(0, remaining));
            total += remaining;
          }
          truncated = true;
          res.destroy();
          resolve({
            statusCode,
            headers: res.headers,
            rawSetCookies,
            body: Buffer.concat(chunks).toString('utf8'),
            byteLength: total,
            truncated,
          });
          return;
        }
        chunks.push(chunk);
        total += chunk.length;
      });

      res.on('end', () => {
        resolve({
          statusCode,
          headers: res.headers,
          rawSetCookies,
          body: Buffer.concat(chunks).toString('utf8'),
          byteLength: total,
          truncated,
        });
      });

      res.on('error', (err) => {
        if (truncated) return;
        reject(err);
      });
    });

    if (params.signal) {
      const onAbort = () => {
        req.destroy(new Error('Request cancelled.'));
      };
      params.signal.addEventListener('abort', onAbort, { once: true });
      req.on('close', () => params.signal?.removeEventListener('abort', onAbort));
    }

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${params.timeoutMs}ms.`));
    });

    req.on('error', (err) => reject(err));
    req.end();
  });
}
