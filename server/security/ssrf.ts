import dns from 'node:dns/promises';
import net from 'node:net';

export interface ValidatedUrlResult {
  valid: boolean;
  normalizedUrl?: string;
  hostname?: string;
  protocol?: 'http:' | 'https:';
  port?: number;
  error?: string;
}

export interface ResolvedHost {
  hostname: string;
  addresses: Array<{ address: string; family: 4 | 6 }>;
  pinnedAddress: string;
  pinnedFamily: 4 | 6;
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.home.arpa',
  '.localdomain',
];

function ipv4ToInt(ip: string): number {
  return ip
    .split('.')
    .reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function inCidr4(ip: string, base: string, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

export function isBlockedIpv4(ip: string): boolean {
  if (!net.isIPv4(ip)) return true;
  const blockedRanges: Array<[string, number]> = [
    ['0.0.0.0', 8],       // Current network / unspecified
    ['10.0.0.0', 8],      // RFC1918 private
    ['100.64.0.0', 10],   // Carrier-grade NAT (RFC6598)
    ['127.0.0.0', 8],     // Loopback
    ['169.254.0.0', 16],  // Link-local & cloud metadata (169.254.169.254)
    ['172.16.0.0', 12],   // RFC1918 private
    ['192.0.0.0', 24],    // IETF protocol assignments
    ['192.0.2.0', 24],    // TEST-NET-1
    ['192.88.99.0', 24],  // 6to4 relay anycast
    ['192.168.0.0', 16],  // RFC1918 private
    ['198.18.0.0', 15],   // Benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24],  // TEST-NET-3
    ['224.0.0.0', 4],     // Multicast
    ['240.0.0.0', 4],     // Reserved / broadcast
  ];
  return blockedRanges.some(([base, prefix]) => inCidr4(ip, base, prefix));
}

function expandIpv6(ip: string): string | null {
  const clean = ip.split('%')[0].toLowerCase();
  if (!net.isIPv6(clean)) return null;

  // Handle IPv4-mapped suffix like ::ffff:192.0.2.1
  let working = clean;
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4 = working.slice(lastColon + 1);
    if (!net.isIPv4(v4)) return null;
    const parts = v4.split('.').map(Number);
    const hex1 = ((parts[0] << 8) | parts[1]).toString(16).padStart(4, '0');
    const hex2 = ((parts[2] << 8) | parts[3]).toString(16).padStart(4, '0');
    working = `${working.slice(0, lastColon)}:${hex1}:${hex2}`;
  }

  const sides = working.split('::');
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;
  const middle = Array(Math.max(0, missing)).fill('0000');
  const full = [...left, ...middle, ...right].map((g) => g.padStart(4, '0'));
  return full.join(':');
}

export function isBlockedIpv6(ip: string): boolean {
  const expanded = expandIpv6(ip);
  if (!expanded) return true;
  if (expanded === '0000:0000:0000:0000:0000:0000:0000:0000') return true; // ::
  if (expanded === '0000:0000:0000:0000:0000:0000:0000:0001') return true; // ::1

  // IPv4-mapped IPv6 ::ffff:a.b.c.d
  if (expanded.startsWith('0000:0000:0000:0000:0000:ffff:')) {
    const tail = expanded.split(':').slice(6);
    const hi = parseInt(tail[0], 16);
    const lo = parseInt(tail[1], 16);
    const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isBlockedIpv4(v4);
  }

  // Unique local fc00::/7
  const firstWord = parseInt(expanded.slice(0, 4), 16);
  if ((firstWord & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((firstWord & 0xffc0) === 0xfe80) return true;
  // Multicast ff00::/8
  if ((firstWord & 0xff00) === 0xff00) return true;
  // Documentation 2001:db8::/32
  if (expanded.startsWith('2001:0db8:')) return true;
  // NAT64 well-known prefix 64:ff9b::/96 (can embed private IPv4)
  if (expanded.startsWith('0064:ff9b:')) return true;

  return false;
}

export function isBlockedIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  if (net.isIPv4(clean)) return isBlockedIpv4(clean);
  if (net.isIPv6(clean)) return isBlockedIpv6(clean);
  return true;
}

export function isHostnameAllowed(rawHostname: string): { allowed: boolean; reason?: string } {
  const hostname = rawHostname.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!hostname || hostname.length > 253) {
    return { allowed: false, reason: 'Invalid hostname length.' };
  }
  if (BLOCKED_HOSTNAMES.has(hostname)) {
    return { allowed: false, reason: 'Localhost and internal metadata hostnames are not permitted.' };
  }
  if (BLOCKED_SUFFIXES.some((suffix) => hostname.endsWith(suffix))) {
    return { allowed: false, reason: 'Internal or local network domain suffixes are not permitted.' };
  }
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) {
      return { allowed: false, reason: 'Private, loopback, link-local, and reserved IP addresses are blocked.' };
    }
    return { allowed: true };
  }
  // Strict FQDN check (must have a valid TLD, no underscores/spaces/control chars)
  const fqdnRegex = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
  if (!fqdnRegex.test(hostname)) {
    return { allowed: false, reason: 'Enter a valid public domain name (e.g., example.com).' };
  }
  return { allowed: true };
}

export function validateTargetUrl(rawInput: string): ValidatedUrlResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Website URL is required.' };
  }

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Invalid URL format. Example: https://example.com' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: 'Only http:// and https:// URLs are supported.' };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Embedded credentials in URLs are not permitted.' };
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (port !== 80 && port !== 443) {
    return { valid: false, error: 'Only standard web ports (80 and 443) are permitted for outbound scanning.' };
  }

  const hostCheck = isHostnameAllowed(parsed.hostname);
  if (!hostCheck.allowed) {
    return { valid: false, error: hostCheck.reason };
  }

  const normalizedHostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const normalizedUrl = `${parsed.protocol}//${normalizedHostname}${parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : ''}`;

  return {
    valid: true,
    normalizedUrl,
    hostname: normalizedHostname,
    protocol: parsed.protocol,
    port,
  };
}

/**
 * Resolves a hostname via DNS and verifies EVERY returned IP address is a public routable IP.
 * Protects against SSRF and DNS rebinding attacks by returning a pinned IP for outbound connections.
 */
export async function resolveAndValidateHost(hostname: string, timeoutMs = 5000): Promise<ResolvedHost> {
  const cleanHost = hostname.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  const hostCheck = isHostnameAllowed(cleanHost);
  if (!hostCheck.allowed) {
    throw new Error(hostCheck.reason || 'Hostname blocked by security policy.');
  }

  if (net.isIP(cleanHost)) {
    const family: 4 | 6 = net.isIPv4(cleanHost) ? 4 : 6;
    if (isBlockedIp(cleanHost)) {
      throw new Error(`Target IP ${cleanHost} is blocked by SSRF policy.`);
    }
    return {
      hostname: cleanHost,
      addresses: [{ address: cleanHost, family }],
      pinnedAddress: cleanHost,
      pinnedFamily: family,
    };
  }

  const lookupPromise = dns.lookup(cleanHost, { all: true, verbatim: true });
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`DNS lookup timed out for ${cleanHost}`)), timeoutMs);
  });

  let records: Array<{ address: string; family: number }>;
  try {
    records = await Promise.race([lookupPromise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }

  if (!records || records.length === 0) {
    throw new Error(`No DNS A/AAAA records resolved for ${cleanHost}.`);
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new Error(
        `Blocked outbound connection: ${cleanHost} resolved to non-public IP address (${rec.address}).`
      );
    }
  }

  // Prefer IPv4 for broad compatibility if available
  const preferred = records.find((r) => r.family === 4) || records[0];
  return {
    hostname: cleanHost,
    addresses: records.map((r) => ({ address: r.address, family: (r.family === 6 ? 6 : 4) })),
    pinnedAddress: preferred.address,
    pinnedFamily: preferred.family === 6 ? 6 : 4,
  };
}

/**
 * Ensures a redirect target remains within the authorized domain scope (exact host or www. variant).
 */
export function isWithinAuthorizedScope(redirectHostname: string, authorizedHostname: string): boolean {
  const redir = redirectHostname.toLowerCase().replace(/\.$/, '');
  const auth = authorizedHostname.toLowerCase().replace(/\.$/, '');
  if (redir === auth) return true;
  if (redir === `www.${auth}`) return true;
  if (`www.${redir}` === auth) return true;
  return false;
}
