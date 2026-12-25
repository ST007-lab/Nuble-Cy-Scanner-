import type { ModuleExecutionResult, RawFinding } from '../../types.ts';

export function runMixedContentModule(params: {
  affectedUrl: string;
  html: string;
  isHttps: boolean;
}): ModuleExecutionResult {
  const started = Date.now();
  const now = new Date().toISOString();
  const findings: RawFinding[] = [];

  if (!params.isHttps) {
    findings.push({
      check_id: 'MXC-001',
      module: 'MIXED_CONTENT',
      title: 'Mixed Content Check Not Applicable (HTTP Page)',
      category: 'INCONCLUSIVE_RESULT',
      status: 'NOT_TESTED',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'Mixed-content checks only apply to pages served over HTTPS.',
      evidence: { protocol: 'http:' },
      affected_url: params.affectedUrl,
      remediation_summary: 'Enable HTTPS on the website and re-run this assessment.',
      timestamp: now,
    });
    return {
      moduleName: 'MIXED_CONTENT',
      status: 'NOT_TESTED',
      durationMs: Date.now() - started,
      checksRun: 0,
      summary: 'Skipped because final URL was served over HTTP.',
      findings,
    };
  }

  const activeRefs: string[] = [];
  const passiveRefs: string[] = [];
  const formActions: string[] = [];

  // Active mixed content: scripts, stylesheets, iframes, objects
  const activeRegex = /<(?:script|iframe|embed|object)[^>]+(?:src|data)\s*=\s*["'](http:\/\/[^"']+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = activeRegex.exec(params.html)) !== null) {
    if (activeRefs.length < 15) activeRefs.push(m[1]);
  }
  const linkCssRegex = /<link[^>]+rel\s*=\s*["'][^"']*stylesheet[^"']*["'][^>]+href\s*=\s*["'](http:\/\/[^"']+)["']/gi;
  while ((m = linkCssRegex.exec(params.html)) !== null) {
    if (activeRefs.length < 15) activeRefs.push(m[1]);
  }

  // Passive mixed content: images, audio, video
  const passiveRegex = /<(?:img|audio|video|source)[^>]+src\s*=\s*["'](http:\/\/[^"']+)["']/gi;
  while ((m = passiveRegex.exec(params.html)) !== null) {
    if (passiveRefs.length < 15) passiveRefs.push(m[1]);
  }

  // Insecure form actions
  const formRegex = /<form[^>]+action\s*=\s*["'](http:\/\/[^"']+)["']/gi;
  while ((m = formRegex.exec(params.html)) !== null) {
    if (formActions.length < 10) formActions.push(m[1]);
  }

  if (activeRefs.length > 0) {
    findings.push({
      check_id: 'MXC-001',
      module: 'MIXED_CONTENT',
      title: 'Active Mixed Content References Detected',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'HIGH',
      confidence: 'HIGH',
      technical_description: `The HTTPS page references ${activeRefs.length} active resource(s) over plaintext http://. Modern browsers block these or expose execution integrity if loaded.`,
      evidence: { activeHttpResources: activeRefs },
      affected_url: params.affectedUrl,
      remediation_summary: 'Update all script, stylesheet, iframe, and embed URLs to https://.',
      timestamp: now,
    });
  } else {
    findings.push({
      check_id: 'MXC-001',
      module: 'MIXED_CONTENT',
      title: 'No Active Mixed Content Detected',
      category: 'INFORMATIONAL_OBSERVATION',
      status: 'PASS',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      technical_description: 'No scripts, stylesheets, or frames reference plaintext http:// URLs.',
      evidence: { activeHttpResources: [] },
      affected_url: params.affectedUrl,
      remediation_summary: 'No action required.',
      timestamp: now,
    });
  }

  if (passiveRefs.length > 0) {
    findings.push({
      check_id: 'MXC-002',
      module: 'MIXED_CONTENT',
      title: 'Passive Mixed Content References Detected',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'WARNING',
      severity: 'LOW',
      confidence: 'HIGH',
      technical_description: `Found ${passiveRefs.length} media reference(s) using plaintext http:// on an HTTPS page.`,
      evidence: { passiveHttpResources: passiveRefs },
      affected_url: params.affectedUrl,
      remediation_summary: 'Switch image, audio, and video sources to https:// to prevent browser warnings.',
      timestamp: now,
    });
  }

  if (formActions.length > 0) {
    findings.push({
      check_id: 'MXC-003',
      module: 'MIXED_CONTENT',
      title: 'HTML Form Submits Over Plaintext HTTP',
      category: 'SECURITY_MISCONFIGURATION',
      status: 'FAIL',
      severity: 'HIGH',
      confidence: 'HIGH',
      technical_description: `Found ${formActions.length} <form> element(s) with an insecure http:// action target.`,
      evidence: { insecureFormActions: formActions },
      affected_url: params.affectedUrl,
      remediation_summary: 'Update all form action URLs to https:// so user input is encrypted in transit.',
      timestamp: now,
    });
  }

  const hasFail = findings.some((f) => f.status === 'FAIL');
  const hasWarn = findings.some((f) => f.status === 'WARNING');
  return {
    moduleName: 'MIXED_CONTENT',
    status: hasFail ? 'FAIL' : hasWarn ? 'WARNING' : 'PASS',
    durationMs: Date.now() - started,
    checksRun: 3,
    summary: `Scanned HTML for insecure http:// refs (${activeRefs.length} active, ${passiveRefs.length} passive, ${formActions.length} forms).`,
    findings,
  };
}
