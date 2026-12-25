import type { IncomingHttpHeaders } from 'node:http';
import { config } from '../../config.ts';
import { logApiUsage } from '../../db/sqlite.ts';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

interface SoftwareFingerprint {
  product: string;
  version: string;
  source: string;
  cpeVendor: string;
  cpeProduct: string;
}

function extractFingerprints(headers: IncomingHttpHeaders, html: string): {
  withVersion: SoftwareFingerprint[];
  withoutVersion: string[];
} {
  const withVersion: SoftwareFingerprint[] = [];
  const withoutVersion: string[] = [];

  const server = typeof headers.server === 'string' ? headers.server : '';
  const poweredBy = typeof headers['x-powered-by'] === 'string' ? headers['x-powered-by'] : '';

  const patterns: Array<{ regex: RegExp; product: string; cpeVendor: string; cpeProduct: string; source: string; text: string }> = [
    { regex: /nginx\/([\d.]+)/i, product: 'Nginx', cpeVendor: 'f5', cpeProduct: 'nginx', source: 'Server header', text: server },
    { regex: /apache\/([\d.]+)/i, product: 'Apache HTTP Server', cpeVendor: 'apache', cpeProduct: 'http_server', source: 'Server header', text: server },
    { regex: /php\/([\d.]+)/i, product: 'PHP', cpeVendor: 'php', cpeProduct: 'php', source: 'X-Powered-By header', text: poweredBy },
    { regex: /openssl\/([\d.a-z]+)/i, product: 'OpenSSL', cpeVendor: 'openssl', cpeProduct: 'openssl', source: 'Server header', text: server },
    { regex: /wordpress\s+([\d.]+)/i, product: 'WordPress', cpeVendor: 'wordpress', cpeProduct: 'wordpress', source: 'HTML meta generator', text: html.slice(0, 12000) },
  ];

  for (const p of patterns) {
    const match = p.text.match(p.regex);
    if (match && match[1]) {
      withVersion.push({
        product: p.product,
        version: match[1],
        source: p.source,
        cpeVendor: p.cpeVendor,
        cpeProduct: p.cpeProduct,
      });
    }
  }

  // Record versionless product names strictly as informational observations (never claim CVEs!)
  if (server && withVersion.length === 0) {
    withoutVersion.push(`Server: ${server}`);
  }
  if (poweredBy && !/php\//i.test(poweredBy)) {
    withoutVersion.push(`X-Powered-By: ${poweredBy}`);
  }

  return { withVersion, withoutVersion };
}

interface NvdCveItem {
  cve?: {
    id?: string;
    descriptions?: Array<{ lang: string; value: string }>;
    metrics?: {
      cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
      cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
    };
  };
}

async function queryNvdAdvisories(fp: SoftwareFingerprint, userId?: string): Promise<Array<{
  cveId: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  score: number | null;
  summary: string;
}>> {
  const started = Date.now();
  const cpeName = `cpe:2.3:a:${fp.cpeVendor}:${fp.cpeProduct}:${fp.version}:*:*:*:*:*:*:*`;
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpeName)}&resultsPerPage=5`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5500);

  try {
    const res = await fetch(url, {
      method: 'GET',
      signal: controller.signal,
      headers: {
        'User-Agent': config.scanner.userAgent,
        ...(config.nvdApiKey ? { apiKey: config.nvdApiKey } : {}),
      },
    });
    logApiUsage({
      userId,
      service: 'NIST_NVD',
      endpoint: '/rest/json/cves/2.0',
      statusCode: res.status,
      durationMs: Date.now() - started,
    });
    if (!res.ok) {
      throw new Error(`NVD API responded with HTTP ${res.status}`);
    }
    const data = (await res.json()) as { vulnerabilities?: NvdCveItem[] };
    const vulns = data.vulnerabilities || [];
    return vulns.slice(0, 5).map((item) => {
      const id = item.cve?.id || 'CVE-UNKNOWN';
      const desc =
        item.cve?.descriptions?.find((d) => d.lang === 'en')?.value ||
        'Advisory retrieved from NIST NVD.';
      const metric =
        item.cve?.metrics?.cvssMetricV31?.[0]?.cvssData ||
        item.cve?.metrics?.cvssMetricV30?.[0]?.cvssData;
      const rawSev = (metric?.baseSeverity || 'MEDIUM').toUpperCase();
      const severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' =
        rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MEDIUM' || rawSev === 'LOW'
          ? rawSev
          : 'MEDIUM';
      return {
        cveId: id,
        severity,
        score: typeof metric?.baseScore === 'number' ? metric.baseScore : null,
        summary: desc.slice(0, 280),
      };
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function runVulnIntelModule(params: {
  affectedUrl: string;
  headers: IncomingHttpHeaders;
  html: string;
  userId?: string;
  skipExternalLookup?: boolean;
}): Promise<ModuleExecutionResult> {
  const started = Date.now();
  const now = new Date().toISOString();
  const findings: RawFinding[] = [];
  const { withVersion, withoutVersion } = extractFingerprints(params.headers, params.html);

  if (withVersion.length === 0) {
    findings.push({
      check_id: 'VUL-001',
      module: 'VULNERABILITY_INTEL',
      title: 'No Specific Software Versions Exposed for Advisory Matching',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description:
        withoutVersion.length > 0
          ? `Observed technology indicator(s) without version numbers (${withoutVersion.join(', ')}). Per assessment policy, no vulnerability is inferred without a verifiable version.`
          : 'No versioned software fingerprints were detected in HTTP headers or page metadata.',
      evidence: { versionlessIndicators: withoutVersion, matchedVersionedProducts: [] },
      affected_url: params.affectedUrl,
      remediation_summary: 'Continue suppressing explicit software version banners and maintain regular dependency patching.',
      timestamp: now,
    });

    return {
      moduleName: 'VULNERABILITY_INTEL',
      status: 'PASS',
      durationMs: Date.now() - started,
      checksRun: 1,
      summary: 'No versioned software banners exposed; NVD lookup not required.',
      findings,
    };
  }

  let checksRun = 0;
  let hadError = false;
  let hadAdvisory = false;

  for (const fp of withVersion) {
    checksRun += 1;
    if (params.skipExternalLookup) {
      findings.push({
        check_id: `VUL-${String(checksRun).padStart(3, '0')}`,
        module: 'VULNERABILITY_INTEL',
        title: `Software Version Observed: ${fp.product} ${fp.version}`,
        category: 'INCONCLUSIVE_RESULT',
        status: 'NOT_TESTED',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        technical_description: `Detected ${fp.product} ${fp.version} via ${fp.source}. External advisory lookup was skipped in this context.`,
        evidence: { product: fp.product, version: fp.version, source: fp.source },
        affected_url: params.affectedUrl,
        remediation_summary: 'Verify this version against vendor security advisories and NIST NVD.',
        timestamp: now,
      });
      continue;
    }

    try {
      const advisories = await queryNvdAdvisories(fp, params.userId);
      if (advisories.length === 0) {
        findings.push({
          check_id: `VUL-${String(checksRun).padStart(3, '0')}`,
          module: 'VULNERABILITY_INTEL',
          title: `No NVD Advisories Matched for ${fp.product} ${fp.version}`,
          category: 'INFORMATIONAL_OBSERVATION',
          status: 'PASS',
          severity: 'INFORMATIONAL',
          confidence: 'MEDIUM',
          technical_description: `Queried NIST NVD 2.0 for ${fp.product} ${fp.version} (from ${fp.source}); no CPE-matched CVE entries were returned.`,
          evidence: { product: fp.product, version: fp.version, source: fp.source, advisoryCount: 0 },
          affected_url: params.affectedUrl,
          remediation_summary: 'Verify distribution backports and keep software up to date.',
          timestamp: now,
        });
      } else {
        hadAdvisory = true;
        const highest = advisories.reduce(
          (acc, cur) =>
            (cur.score ?? 0) > (acc.score ?? 0) ? cur : acc,
          advisories[0]
        );
        findings.push({
          check_id: `VUL-${String(checksRun).padStart(3, '0')}`,
          module: 'VULNERABILITY_INTEL',
          title: `Potential Advisories for ${fp.product} ${fp.version} (${advisories.length})`,
          category: 'POTENTIAL_RISK',
          status: 'WARNING',
          severity: highest.severity,
          confidence: 'MEDIUM',
          technical_description: `Banner reported ${fp.product} ${fp.version}. NIST NVD lists ${advisories.length} advisory match(es) for this version CPE. Note: OS distributions often backport fixes without changing version strings; confirm patch level manually.`,
          evidence: {
            product: fp.product,
            version: fp.version,
            source: fp.source,
            sourceDatabase: 'NIST NVD API 2.0',
            advisories,
          },
          affected_url: params.affectedUrl,
          remediation_summary: `Review the matched CVEs for ${fp.product} ${fp.version}, verify whether vendor backports apply, and upgrade to a supported patched release.`,
          timestamp: now,
        });
      }
    } catch (err) {
      hadError = true;
      findings.push({
        check_id: `VUL-${String(checksRun).padStart(3, '0')}`,
        module: 'VULNERABILITY_INTEL',
        title: `NVD Advisory Lookup Unavailable for ${fp.product} ${fp.version}`,
        category: 'INCONCLUSIVE_RESULT',
        status: 'ERROR',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        technical_description: `Detected ${fp.product} ${fp.version}, but the NIST NVD API query failed or timed out.`,
        evidence: {
          product: fp.product,
          version: fp.version,
          error: err instanceof Error ? err.message : 'NVD request failed',
        },
        affected_url: params.affectedUrl,
        remediation_summary: 'Manually verify the version against https://nvd.nist.gov or re-run the scan later.',
        timestamp: now,
      });
    }
  }

  return {
    moduleName: 'VULNERABILITY_INTEL',
    status: hadAdvisory ? 'WARNING' : hadError ? 'ERROR' : 'PASS',
    durationMs: Date.now() - started,
    checksRun,
    summary: `Analyzed ${withVersion.length} versioned fingerprint(s) against NIST NVD.`,
    findings,
  };
}
