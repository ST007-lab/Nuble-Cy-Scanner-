import dns from 'node:dns/promises';
import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`DNS query timed out after ${ms}ms`)), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function getBaseDomain(hostname: string): string {
  const parts = hostname.toLowerCase().replace(/^www\./, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
}

export async function runDnsSecurityModule(params: {
  hostname: string;
  dkimSelector?: string;
}): Promise<ModuleExecutionResult> {
  const started = Date.now();
  const now = new Date().toISOString();
  const findings: RawFinding[] = [];
  const baseDomain = getBaseDomain(params.hostname);
  const targetRef = `dns://${baseDomain}`;
  let checksRun = 0;

  // 1. Nameservers
  checksRun += 1;
  let nameservers: string[] = [];
  try {
    nameservers = await withTimeout(dns.resolveNs(baseDomain), 4500);
    findings.push({
      check_id: 'DNS-001',
      module: 'DNS_SECURITY',
      title: nameservers.length >= 2 ? 'Redundant Nameservers Configured' : 'Single Nameserver Detected',
      category: nameservers.length >= 2 ? 'INFORMATIONAL_OBSERVATION' : 'POTENTIAL_RISK',
      status: nameservers.length >= 2 ? 'PASS' : 'WARNING',
      severity: nameservers.length >= 2 ? 'INFORMATIONAL' : 'LOW',
      confidence: 'HIGH',
      technical_description:
        nameservers.length >= 2
          ? `Domain advertises ${nameservers.length} authoritative nameservers.`
          : 'Only one authoritative nameserver was returned, creating a single point of failure.',
      evidence: { domain: baseDomain, nameservers },
      affected_url: targetRef,
      remediation_summary:
        nameservers.length >= 2
          ? 'No action required.'
          : 'Configure at least two geographically diverse authoritative nameservers.',
      timestamp: now,
    });
  } catch (err) {
    findings.push({
      check_id: 'DNS-001',
      module: 'DNS_SECURITY',
      title: 'Nameserver Lookup Inconclusive',
      category: 'INCONCLUSIVE_RESULT',
      status: 'ERROR',
      severity: 'INFORMATIONAL',
      confidence: 'LOW',
      technical_description: 'Could not retrieve NS records during assessment.',
      evidence: { domain: baseDomain, error: err instanceof Error ? err.message : 'DNS error' },
      affected_url: targetRef,
      remediation_summary: 'Verify DNS zone delegation and try scanning again.',
      timestamp: now,
    });
  }

  // 2. SPF Record
  checksRun += 1;
  try {
    const txtRecords = await withTimeout(dns.resolveTxt(baseDomain), 4500);
    const flat = txtRecords.map((chunks) => chunks.join('').trim());
    const spfRecords = flat.filter((t) => /^v=spf1\b/i.test(t));

    if (spfRecords.length === 0) {
      findings.push({
        check_id: 'DNS-002',
        module: 'DNS_SECURITY',
        title: 'Missing SPF TXT Record',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'WARNING',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description:
          'No SPF record (v=spf1) was found. Without SPF, external mail servers cannot verify which IPs are authorized to send mail for this domain.',
        evidence: { domain: baseDomain, observed: null, expected: 'v=spf1 ... -all' },
        affected_url: targetRef,
        remediation_summary:
          'Publish a single SPF TXT record authorizing your mail senders (or "v=spf1 -all" if the domain does not send email).',
        timestamp: now,
      });
    } else if (spfRecords.length > 1) {
      findings.push({
        check_id: 'DNS-002',
        module: 'DNS_SECURITY',
        title: 'Multiple SPF Records Found (RFC Violation)',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'FAIL',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description: 'Multiple v=spf1 records exist. Receivers treat multiple SPF records as a permerror.',
        evidence: { domain: baseDomain, observed: spfRecords },
        affected_url: targetRef,
        remediation_summary: 'Consolidate all authorized senders into a single v=spf1 TXT record.',
        timestamp: now,
      });
    } else {
      const spf = spfRecords[0];
      const hasPlusAll = /\+all\b/i.test(spf);
      const hasSoftFail = /~all\b/i.test(spf);
      const hasHardFail = /-all\b/i.test(spf);
      if (hasPlusAll) {
        findings.push({
          check_id: 'DNS-002',
          module: 'DNS_SECURITY',
          title: 'Overly Permissive SPF Record (+all)',
          category: 'SECURITY_MISCONFIGURATION',
          status: 'FAIL',
          severity: 'HIGH',
          confidence: 'HIGH',
          technical_description: 'The SPF record uses +all, which allows any host worldwide to send email as this domain.',
          evidence: { domain: baseDomain, observed: spf, expected: '-all or ~all' },
          affected_url: targetRef,
          remediation_summary: 'Replace +all with ~all during testing and -all once authorized senders are verified.',
          timestamp: now,
        });
      } else {
        findings.push({
          check_id: 'DNS-002',
          module: 'DNS_SECURITY',
          title: hasHardFail ? 'Strict SPF Record Configured' : hasSoftFail ? 'SPF Record Configured (SoftFail)' : 'SPF Record Present Without Explicit -all',
          category: hasHardFail || hasSoftFail ? 'INFORMATIONAL_OBSERVATION' : 'SECURITY_MISCONFIGURATION',
          status: hasHardFail ? 'PASS' : 'WARNING',
          severity: hasHardFail || hasSoftFail ? 'INFORMATIONAL' : 'LOW',
          confidence: 'HIGH',
          technical_description: `Observed SPF record: ${spf}`,
          evidence: { domain: baseDomain, observed: spf },
          affected_url: targetRef,
          remediation_summary: hasHardFail
            ? 'No action required.'
            : 'After verifying all legitimate mail senders, consider switching the qualifier to -all.',
          timestamp: now,
        });
      }
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENODATA' || code === 'ENOTFOUND') {
      findings.push({
        check_id: 'DNS-002',
        module: 'DNS_SECURITY',
        title: 'Missing SPF TXT Record',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'WARNING',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description: 'No TXT records exist for this domain, so SPF email sender policy is absent.',
        evidence: { domain: baseDomain, dnsCode: code },
        affected_url: targetRef,
        remediation_summary: 'Publish an SPF TXT record ("v=spf1 -all" if no email is sent from this domain).',
        timestamp: now,
      });
    } else {
      findings.push({
        check_id: 'DNS-002',
        module: 'DNS_SECURITY',
        title: 'SPF Check Inconclusive',
        category: 'INCONCLUSIVE_RESULT',
        status: 'ERROR',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        technical_description: 'DNS TXT lookup failed for SPF inspection.',
        evidence: { domain: baseDomain, error: err instanceof Error ? err.message : 'DNS error' },
        affected_url: targetRef,
        remediation_summary: 'Re-run the scan once DNS resolver connectivity is confirmed.',
        timestamp: now,
      });
    }
  }

  // 3. DMARC Record
  checksRun += 1;
  const dmarcHost = `_dmarc.${baseDomain}`;
  try {
    const dmarcTxt = await withTimeout(dns.resolveTxt(dmarcHost), 4500);
    const records = dmarcTxt.map((c) => c.join('').trim()).filter((t) => /^v=DMARC1\b/i.test(t));
    if (records.length === 0) {
      findings.push({
        check_id: 'DNS-003',
        module: 'DNS_SECURITY',
        title: 'Missing DMARC Policy Record',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'WARNING',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description: 'No DMARC TXT record was found at _dmarc.',
        evidence: { target: dmarcHost, observed: null, expected: 'v=DMARC1; p=quarantine; ...' },
        affected_url: `dns://${dmarcHost}`,
        remediation_summary: 'Publish a DMARC record starting with p=none for monitoring, then progress to p=quarantine or p=reject.',
        timestamp: now,
      });
    } else {
      const rec = records[0];
      const policyMatch = rec.match(/\bp=([a-z]+)/i);
      const policy = policyMatch ? policyMatch[1].toLowerCase() : 'none';
      if (policy === 'none') {
        findings.push({
          check_id: 'DNS-003',
          module: 'DNS_SECURITY',
          title: 'DMARC Policy Set to Monitoring Only (p=none)',
          category: 'SECURITY_MISCONFIGURATION',
          status: 'WARNING',
          severity: 'LOW',
          confidence: 'HIGH',
          technical_description: 'DMARC is published but does not instruct receivers to quarantine or reject unauthenticated mail.',
          evidence: { target: dmarcHost, observed: rec, policy },
          affected_url: `dns://${dmarcHost}`,
          remediation_summary: 'Once legitimate mail alignment is confirmed, advance DMARC policy to p=quarantine or p=reject.',
          timestamp: now,
        });
      } else {
        findings.push({
          check_id: 'DNS-003',
          module: 'DNS_SECURITY',
          title: `DMARC Enforcement Policy Active (p=${policy})`,
          category: 'INFORMATIONAL_OBSERVATION',
          status: 'PASS',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          technical_description: `DMARC actively enforces "${policy}" for failing messages.`,
          evidence: { target: dmarcHost, observed: rec, policy },
          affected_url: `dns://${dmarcHost}`,
          remediation_summary: 'No action required. Monitor aggregate reports periodically.',
          timestamp: now,
        });
      }
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENODATA' || code === 'ENOTFOUND') {
      findings.push({
        check_id: 'DNS-003',
        module: 'DNS_SECURITY',
        title: 'Missing DMARC Policy Record',
        category: 'SECURITY_MISCONFIGURATION',
        status: 'WARNING',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        technical_description: `No DMARC record exists at ${dmarcHost}, leaving domain spoofing enforcement undefined.`,
        evidence: { target: dmarcHost, dnsCode: code },
        affected_url: `dns://${dmarcHost}`,
        remediation_summary: 'Create a _dmarc TXT record with v=DMARC1; p=quarantine (or p=none during initial rollout).',
        timestamp: now,
      });
    } else {
      findings.push({
        check_id: 'DNS-003',
        module: 'DNS_SECURITY',
        title: 'DMARC Check Inconclusive',
        category: 'INCONCLUSIVE_RESULT',
        status: 'ERROR',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        technical_description: 'DNS lookup for _dmarc failed.',
        evidence: { target: dmarcHost, error: err instanceof Error ? err.message : 'DNS error' },
        affected_url: `dns://${dmarcHost}`,
        remediation_summary: 'Retry after confirming DNS resolver availability.',
        timestamp: now,
      });
    }
  }

  // 4. CAA Record
  checksRun += 1;
  try {
    const caaRecords = await withTimeout(dns.resolveCaa(baseDomain), 4500);
    if (!caaRecords || caaRecords.length === 0) {
      findings.push({
        check_id: 'DNS-004',
        module: 'DNS_SECURITY',
        title: 'No CAA Record Published',
        category: 'INFORMATIONAL_OBSERVATION',
        status: 'WARNING',
        severity: 'LOW',
        confidence: 'HIGH',
        technical_description:
          'Certification Authority Authorization (CAA) records are not configured to restrict which CAs can issue TLS certificates.',
        evidence: { domain: baseDomain, observed: [] },
        affected_url: targetRef,
        remediation_summary: 'Add CAA records specifying only the certificate authorities authorized for your domain.',
        timestamp: now,
      });
    } else {
      findings.push({
        check_id: 'DNS-004',
        module: 'DNS_SECURITY',
        title: 'CAA Records Configured',
        category: 'INFORMATIONAL_OBSERVATION',
        status: 'PASS',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        technical_description: 'Authorized Certificate Authorities are restricted via DNS CAA records.',
        evidence: { domain: baseDomain, observed: caaRecords },
        affected_url: targetRef,
        remediation_summary: 'Keep CAA records synchronized when changing TLS certificate providers.',
        timestamp: now,
      });
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENODATA' || code === 'ENOTFOUND') {
      findings.push({
        check_id: 'DNS-004',
        module: 'DNS_SECURITY',
        title: 'No CAA Record Published',
        category: 'INFORMATIONAL_OBSERVATION',
        status: 'WARNING',
        severity: 'LOW',
        confidence: 'HIGH',
        technical_description: 'No DNS CAA record was found for the domain.',
        evidence: { domain: baseDomain, dnsCode: code },
        affected_url: targetRef,
        remediation_summary: 'Add a CAA DNS record restricting certificate issuance to your approved CA.',
        timestamp: now,
      });
    } else {
      findings.push({
        check_id: 'DNS-004',
        module: 'DNS_SECURITY',
        title: 'CAA Lookup Inconclusive',
        category: 'INCONCLUSIVE_RESULT',
        status: 'ERROR',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        technical_description: 'DNS CAA query returned an error.',
        evidence: { domain: baseDomain, error: err instanceof Error ? err.message : 'DNS error' },
        affected_url: targetRef,
        remediation_summary: 'Verify DNS server support for CAA queries.',
        timestamp: now,
      });
    }
  }

  // 5. Optional DKIM Selector check (only when supplied)
  if (params.dkimSelector && /^[a-z0-9._-]{1,63}$/i.test(params.dkimSelector)) {
    checksRun += 1;
    const dkimHost = `${params.dkimSelector}._domainkey.${baseDomain}`;
    try {
      const txt = await withTimeout(dns.resolveTxt(dkimHost), 4500);
      const joined = txt.map((c) => c.join('').trim());
      const validDkim = joined.some((r) => /v=DKIM1/i.test(r) || /p=[A-Za-z0-9+/=]{16,}/.test(r));
      findings.push({
        check_id: 'DNS-005',
        module: 'DNS_SECURITY',
        title: validDkim ? `DKIM Selector "${params.dkimSelector}" Found` : `DKIM Selector "${params.dkimSelector}" Invalid`,
        category: validDkim ? 'INFORMATIONAL_OBSERVATION' : 'SECURITY_MISCONFIGURATION',
        status: validDkim ? 'PASS' : 'FAIL',
        severity: validDkim ? 'INFORMATIONAL' : 'MEDIUM',
        confidence: 'HIGH',
        technical_description: validDkim
          ? `Valid DKIM public key record detected at ${dkimHost}.`
          : `Record at ${dkimHost} does not appear to contain a valid DKIM public key.`,
        evidence: { selector: params.dkimSelector, target: dkimHost, recordCount: joined.length },
        affected_url: `dns://${dkimHost}`,
        remediation_summary: validDkim ? 'No action required.' : 'Publish the DKIM TXT record provided by your email service.',
        timestamp: now,
      });
    } catch {
      findings.push({
        check_id: 'DNS-005',
        module: 'DNS_SECURITY',
        title: `DKIM Selector "${params.dkimSelector}" Not Found`,
        category: 'SECURITY_MISCONFIGURATION',
        status: 'WARNING',
        severity: 'LOW',
        confidence: 'MEDIUM',
        technical_description: `No TXT record was found at ${dkimHost}.`,
        evidence: { selector: params.dkimSelector, target: dkimHost },
        affected_url: `dns://${dkimHost}`,
        remediation_summary: 'Confirm the DKIM selector name and verify DNS propagation.',
        timestamp: now,
      });
    }
  } else {
    findings.push({
      check_id: 'DNS-005',
      module: 'DNS_SECURITY',
      title: 'DKIM Inspection Not Tested (No Selector Supplied)',
      category: 'INCONCLUSIVE_RESULT',
      status: 'NOT_TESTED',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'DKIM uses domain-specific selectors. Provide a selector when starting a scan to test DKIM.',
      evidence: { selector: null },
      affected_url: targetRef,
      remediation_summary: 'Optionally supply your mail provider DKIM selector (e.g., default, google, s1) when creating a scan.',
      timestamp: now,
    });
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING' || f.status === 'ERROR');
  return {
    moduleName: 'DNS_SECURITY',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun,
    summary: `Checked NS, SPF, DMARC, CAA${params.dkimSelector ? `, and DKIM (${params.dkimSelector})` : ''}.`,
    findings,
    metadata: { baseDomain, nameservers },
  };
}
