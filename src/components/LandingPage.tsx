import { useState, type FormEvent } from 'react';
import { ChevronDown, ShieldCheck } from 'lucide-react';

interface LandingPageProps {
  urlInput: string;
  onUrlChange: (value: string) => void;
  onVerifyDomain: (url: string) => void;
  onScanWebsite: (url: string) => void;
  busy?: boolean;
  actionError?: string | null;
}

const MODULES = [
  {
    code: '01',
    title: 'HTTPS & TLS Inspection',
    detail: 'Checks HTTPS availability, HTTP-to-HTTPS redirects, certificate trust chain, expiry dates, hostname match, and negotiated TLS protocol and cipher strength.',
  },
  {
    code: '02',
    title: 'Security Headers',
    detail: 'Evaluates Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.',
  },
  {
    code: '03',
    title: 'DNS Security',
    detail: 'Inspects authoritative nameservers, SPF policy, DMARC enforcement, CAA certificate authority locks, and optional DKIM selectors.',
  },
  {
    code: '04',
    title: 'HTTP Configuration',
    detail: 'Reviews response status codes, redirect chains, Server header disclosure, and X-Powered-By technology fingerprints.',
  },
  {
    code: '05',
    title: 'Cookie Security',
    detail: 'Verifies Secure, HttpOnly, and SameSite attributes on Set-Cookie headers without storing sensitive cookie values.',
  },
  {
    code: '06',
    title: 'Public Exposure Indicators',
    detail: 'Runs non-destructive HEAD checks on a restricted predefined list of paths and checks for automated directory listing signatures.',
  },
  {
    code: '07',
    title: 'Vulnerability Intelligence',
    detail: 'Matches explicitly exposed software versions against the NIST NVD 2.0 advisory database with confidence reporting.',
  },
  {
    code: '08',
    title: 'Mixed Content',
    detail: 'Detects HTTPS pages referencing insecure HTTP scripts, stylesheets, iframes, media assets, or form submission targets.',
  },
  {
    code: '09',
    title: 'Additional Configuration',
    detail: 'Audits CORS wildcard-with-credentials risk, Cross-Origin-Opener-Policy, Subresource Integrity on external scripts, and tab hygiene.',
  },
];

const FAQS = [
  {
    q: 'Why must I verify domain ownership before scanning?',
    a: 'Verification ensures scans run strictly against websites you own or are explicitly authorized to assess. Both DNS TXT records and a /.well-known/nuble-verification.txt file are supported.',
  },
  {
    q: 'Does Google Gemini perform the actual scanning?',
    a: 'No. Deterministic Node.js code performs every DNS, TLS, HTTP, header, cookie, and configuration check. Gemini receives only structured scanner output to explain what was found, why it matters, and how to fix it.',
  },
  {
    q: 'What happens if the AI service is unavailable?',
    a: 'All deterministic technical findings, evidence records, security scores, and PDF reports remain fully available. An AI-unavailable notice is displayed without fabricating explanations.',
  },
  {
    q: 'Does NUBLE CY-SCANNER run destructive or intrusive tests?',
    a: 'No. It performs safe, non-destructive HTTP, TLS, DNS, and configuration checks. It never runs brute-force attacks, denial-of-service probes, credential guessing, or exploitation payloads.',
  },
  {
    q: 'How is the 0–100 security score calculated?',
    a: 'Scores start at 100 and deduct severity weights scaled by finding confidence and category. Untested or errored modules are excluded from PASS coverage and never raise your score. The score is an indicator, not a guarantee of security.',
  },
];

export function LandingPage({
  urlInput,
  onUrlChange,
  onVerifyDomain,
  onScanWebsite,
  busy = false,
  actionError = null,
}: LandingPageProps) {
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const [reportImgFailed, setReportImgFailed] = useState(false);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    onScanWebsite(urlInput);
  };

  return (
    <div className="bg-[#05070B]">
      {/* Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-800/70">
        {/* Background Image with Measured Scrim */}
        <div className="pointer-events-none absolute inset-0">
          {!heroImgFailed ? (
            <img
              src="/src/assets/images/hero_security_architecture_1798121546538.jpg"
              alt=""
              referrerPolicy="no-referrer"
              onError={() => setHeroImgFailed(true)}
              className="h-full w-full object-cover opacity-55"
            />
          ) : (
            <div className="h-full w-full bg-gradient-to-br from-[#070B14] via-[#0B1426] to-[#05070B]" />
          )}
          <div className="absolute inset-0 bg-gradient-to-b from-[#05070B]/70 via-[#05070B]/65 to-[#05070B]" />
        </div>

        <div className="relative mx-auto max-w-7xl px-6 py-20 lg:py-28">
          <div className="max-w-3xl">
            <p className="text-sm font-medium tracking-wide text-blue-400">
              NUBLIX TECH · Your Website. Our Watch.
            </p>
            <h1
              className="mt-4 font-display font-bold tracking-tight text-white"
              style={{ fontSize: 'clamp(2.25rem, 4.4vw, 3.75rem)', lineHeight: 1.08 }}
            >
              Know Your Website&apos;s Security. Before Attackers Do.
            </h1>
            <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
              Discover vulnerabilities, identify security weaknesses, and strengthen your website with NUBLE CY-SCANNER.
            </p>

            {/* Primary Scan & Verification Form */}
            <form onSubmit={handleSubmit} className="mt-9 max-w-2xl">
              <div className="flex flex-col gap-3 rounded-lg border border-slate-700/80 bg-[#0B111E]/95 p-2 backdrop-blur-sm sm:flex-row sm:items-center">
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => onUrlChange(e.target.value)}
                  placeholder="https://yourdomain.com"
                  aria-label="Website URL"
                  className="min-w-0 flex-1 bg-transparent px-3.5 py-2.5 font-mono text-sm text-white placeholder-slate-500 focus:outline-none"
                />
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => onVerifyDomain(urlInput)}
                    className="whitespace-nowrap rounded-md border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-semibold text-slate-100 transition-colors hover:border-slate-500 hover:text-white disabled:opacity-60"
                  >
                    Verify Domain
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="whitespace-nowrap rounded-md bg-blue-600 px-5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-60"
                  >
                    Scan Website
                  </button>
                </div>
              </div>

              {actionError && (
                <p className="mt-3 text-sm text-amber-300" role="alert">
                  {actionError}
                </p>
              )}

              <p className="mt-3 text-xs text-slate-400">
                Ownership verification required before active scanning · Public hostnames only · Private and internal IP ranges blocked
              </p>
            </form>
          </div>
        </div>
      </section>

      {/* Dual-Engine Core Principle */}
      <section className="border-b border-slate-800/70 bg-[#070B14]">
        <div className="mx-auto max-w-7xl px-6 py-16">
          <div className="grid gap-10 lg:grid-cols-3 lg:divide-x lg:divide-slate-800/80">
            <div className="lg:pr-8">
              <p className="text-xs font-medium text-blue-400">Engine 1 · Deterministic Scanner</p>
              <h2 className="mt-2 font-display text-xl font-semibold text-white">Code Scans.</h2>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                Every check runs predefined Node.js HTTPS, TLS, DNS, header, cookie, and exposure rules with strict SSRF and redirect protections.
              </p>
            </div>
            <div className="lg:px-8">
              <p className="text-xs font-medium text-blue-400">Engine 2 · Gemini Explanations</p>
              <h2 className="mt-2 font-display text-xl font-semibold text-white">AI Explains.</h2>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                Gemini receives only verified structured scanner JSON to explain impact, root cause, and fixes in plain and technical language—never inventing findings.
              </p>
            </div>
            <div className="lg:pl-8">
              <p className="text-xs font-medium text-blue-400">Remediation Workflow</p>
              <h2 className="mt-2 font-display text-xl font-semibold text-white">Users Take Action.</h2>
              <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                Track finding states, verify remediation with a follow-up scan, compare score history, and download executive-ready PDF reports.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="mx-auto max-w-7xl px-6 py-20">
        <div className="max-w-2xl">
          <h2 className="font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
            How It Works
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-slate-400 sm:text-base">
            From authorization to remediation verification in four transparent steps.
          </p>
        </div>

        <div className="mt-12 grid gap-8 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              step: '01',
              title: 'Submit Your Domain',
              text: 'Enter a public HTTP or HTTPS website URL. Private, loopback, and cloud metadata targets are automatically rejected.',
            },
            {
              step: '02',
              title: 'Verify Ownership',
              text: 'Publish a DNS TXT record at _nuble-verify or host a verification token file under /.well-known/nuble-verification.txt.',
            },
            {
              step: '03',
              title: 'Run Live Inspection',
              text: 'Track real backend progress across 13 stages while independent modules gather TLS, DNS, HTTP, cookie, and exposure evidence.',
            },
            {
              step: '04',
              title: 'Review & Download PDF',
              text: 'Inspect prioritized findings with Gemini explanations, verify fixes with a re-scan, and export a formatted PDF report.',
            },
          ].map((item) => (
            <div key={item.step} className="border-t border-slate-800 pt-6">
              <span className="font-mono text-xs font-medium text-blue-400 tabular-nums">
                {item.step}
              </span>
              <h3 className="mt-3 font-display text-base font-semibold text-white">
                {item.title}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-400">{item.text}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Security Checks */}
      <section id="security-checks" className="border-t border-slate-800/70 bg-[#070B14]">
        <div className="mx-auto max-w-7xl px-6 py-20">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
              Nine Deterministic Inspection Modules
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-400 sm:text-base">
              Every module executes real predefined code and reports exact observed evidence. Errors and untested checks are never converted to passes.
            </p>
          </div>

          <div className="mt-12 grid gap-x-10 gap-y-8 md:grid-cols-2 lg:grid-cols-3">
            {MODULES.map((m) => (
              <div
                key={m.code}
                className="rounded-lg border border-slate-800/80 bg-[#0B111E]/70 p-6"
              >
                <p className="font-mono text-xs text-slate-500 tabular-nums">Module {m.code}</p>
                <h3 className="mt-2 font-display text-base font-semibold text-white">{m.title}</h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-400">{m.detail}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Sample Security Report Format */}
      <section id="sample-report" className="border-t border-slate-800/70">
        <div className="mx-auto max-w-7xl px-6 py-20">
          <div className="grid items-stretch gap-10 lg:grid-cols-12">
            <div className="flex flex-col justify-center lg:col-span-5">
              <p className="text-xs font-medium text-blue-400">Deliverable Preview · Illustrative Format</p>
              <h2 className="mt-2 font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
                Executive-Ready PDF Security Reports
              </h2>
              <p className="mt-4 text-sm leading-relaxed text-slate-400">
                Every completed assessment generates a structured, downloadable PDF containing authorized scope, deterministic scoring methodology, technical evidence, Gemini explanations, and actionable verification steps.
              </p>
              <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
                <li>1. Branded cover with domain, timestamp, and verification method</li>
                <li>2. Deterministic 0–100 score and scan coverage breakdown</li>
                <li>3. Severity-ordered findings with observed vs. expected evidence</li>
                <li>4. Gemini plain-language and technical remediation instructions</li>
                <li>5. Explicit assessment limitations and safety disclaimer</li>
              </ul>
            </div>

            <div className="relative overflow-hidden rounded-xl border border-slate-800 bg-[#0B111E] lg:col-span-7">
              <div className="relative h-28 overflow-hidden border-b border-slate-800">
                {!reportImgFailed ? (
                  <img
                    src="/src/assets/images/report_preview_backdrop_1798121547905.jpg"
                    alt="Anodized dark navy architectural fins representing structured security report layers"
                    referrerPolicy="no-referrer"
                    onError={() => setReportImgFailed(true)}
                    className="h-full w-full object-cover opacity-70"
                  />
                ) : (
                  <div className="h-full w-full bg-gradient-to-r from-[#0B111E] to-[#11203B]" />
                )}
                <div className="absolute inset-0 bg-gradient-to-r from-[#05070B]/90 via-[#05070B]/70 to-transparent" />
                <div className="absolute inset-0 flex items-center justify-between px-6">
                  <div>
                    <p className="font-display text-sm font-bold text-white">NUBLE CY-SCANNER</p>
                    <p className="text-xs text-blue-300">Sample Report Structure (Not a Live Scan)</p>
                  </div>
                  <ShieldCheck className="h-6 w-6 text-blue-400" />
                </div>
              </div>

              <div className="p-6 font-mono text-xs text-slate-300 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3 text-slate-400">
                  <span>Scope: verified-domain.example</span>
                  <span>Format: Structured JSON + A4 PDF</span>
                </div>

                <div>
                  <p className="text-slate-200 font-semibold">[HDR-003] Missing Security Header</p>
                  <p className="mt-1 text-slate-400">
                    SECURITY_HEADERS · LOW · FAIL · Confidence: HIGH
                  </p>
                  <pre className="mt-2 overflow-x-auto rounded-md border border-slate-800 bg-[#05070B] p-3 text-[11px] leading-relaxed text-blue-200">
{`{
  "header": "X-Content-Type-Options",
  "observed": null,
  "expected": "nosniff"
}`}
                  </pre>
                </div>

                <div className="border-t border-slate-800 pt-3 font-sans text-[11px] leading-relaxed text-slate-400">
                  Disclaimer included in every PDF: &ldquo;This report reflects the security observations collected during the specified assessment. It does not guarantee that the website is free from vulnerabilities or future attacks.&rdquo;
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="border-t border-slate-800/70 bg-[#070B14]">
        <div className="mx-auto max-w-4xl px-6 py-20">
          <h2 className="font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Frequently Asked Questions
          </h2>
          <div className="mt-8 divide-y divide-slate-800 border-t border-b border-slate-800">
            {FAQS.map((item, idx) => {
              const isOpen = openFaq === idx;
              return (
                <div key={item.q}>
                  <button
                    type="button"
                    onClick={() => setOpenFaq(isOpen ? null : idx)}
                    className="flex w-full items-center justify-between gap-4 py-5 text-left"
                    aria-expanded={isOpen}
                  >
                    <span className="font-display text-sm font-semibold text-white sm:text-base">
                      {item.q}
                    </span>
                    <ChevronDown
                      className={`h-4 w-4 shrink-0 text-slate-400 transition-transform duration-150 ${
                        isOpen ? 'rotate-180 text-blue-400' : ''
                      }`}
                    />
                  </button>
                  {isOpen && (
                    <p className="pb-5 pr-8 text-sm leading-relaxed text-slate-400">
                      {item.a}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
