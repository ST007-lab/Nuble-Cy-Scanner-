import { useState, type FormEvent } from 'react';
import { api } from '../api';
import { BrandLogo } from './BrandLogo';

interface FooterProps {
  onNavigateLanding: () => void;
}

export function Footer({ onNavigateLanding }: FooterProps) {
  const [showAbuseForm, setShowAbuseForm] = useState(false);
  const [targetDomain, setTargetDomain] = useState('');
  const [email, setEmail] = useState('');
  const [desc, setDesc] = useState('');
  const [status, setStatus] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleAbuseSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setStatus(null);
    try {
      await api.abuse.submit({
        reporterEmail: email.trim() || undefined,
        targetDomain: targetDomain.trim(),
        description: desc.trim(),
      });
      setStatus('Abuse report submitted. Our security team will review it.');
      setTargetDomain('');
      setEmail('');
      setDesc('');
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'Unable to submit report.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <footer className="border-t border-slate-800/80 bg-[#05070B]">
      <div className="mx-auto max-w-7xl px-6 py-12">
        <div className="grid gap-10 md:grid-cols-3">
          <div>
            <button
              type="button"
              onClick={onNavigateLanding}
              className="flex items-center gap-2.5 font-display text-base font-bold text-white"
            >
              <BrandLogo className="h-6 w-6" />
              <span>NUBLE CY-SCANNER</span>
            </button>
            <p className="mt-3 max-w-xs text-sm leading-relaxed text-slate-400">
              Your Website. Our Watch. Deterministic security assessments paired with clear remediation guidance.
            </p>
            <p className="mt-3 text-xs text-slate-500">A product by NUBLIX TECH.</p>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-slate-200">Platform</h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-400">
              <li>
                <a href="#how-it-works" className="hover:text-white transition-colors">
                  How It Works
                </a>
              </li>
              <li>
                <a href="#security-checks" className="hover:text-white transition-colors">
                  Inspection Modules
                </a>
              </li>
              <li>
                <a href="#sample-report" className="hover:text-white transition-colors">
                  Sample Report
                </a>
              </li>
              <li>
                <a href="#faq" className="hover:text-white transition-colors">
                  Frequently Asked Questions
                </a>
              </li>
            </ul>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-slate-200">Responsible Use</h3>
            <p className="mt-3 text-xs leading-relaxed text-slate-400">
              Active scans are permitted exclusively on domains verified by their authorized owners. No exploitation, brute-force, or denial-of-service testing is performed.
            </p>
            <button
              type="button"
              onClick={() => setShowAbuseForm((prev) => !prev)}
              className="mt-3 text-xs font-medium text-blue-400 underline-offset-4 hover:text-blue-300 hover:underline"
            >
              {showAbuseForm ? 'Close Abuse Report Form' : 'Report Unauthorized Scan / Abuse'}
            </button>
          </div>
        </div>

        {showAbuseForm && (
          <form
            onSubmit={handleAbuseSubmit}
            className="mt-8 rounded-lg border border-slate-800 bg-[#0B111E] p-6 animate-subtle-in"
          >
            <h4 className="font-display text-sm font-semibold text-white">Report Abuse or Unauthorized Scanning</h4>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <input
                type="text"
                required
                placeholder="Affected domain (e.g., example.com)"
                value={targetDomain}
                onChange={(e) => setTargetDomain(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#05070B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="email"
                placeholder="Your email (optional)"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#05070B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>
            <textarea
              required
              minLength={10}
              rows={3}
              placeholder="Describe the concern or unauthorized activity..."
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              className="mt-4 w-full rounded-md border border-slate-700 bg-[#05070B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
            <div className="mt-4 flex flex-wrap items-center justify-between gap-4">
              {status ? <p className="text-xs text-blue-300">{status}</p> : <span />}
              <button
                type="submit"
                disabled={submitting}
                className="rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
              >
                {submitting ? 'Submitting...' : 'Submit Report'}
              </button>
            </div>
          </form>
        )}

        <div className="mt-10 border-t border-slate-800/70 pt-6 text-xs text-slate-500 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <p>© {new Date().getFullYear()} NUBLIX TECH. All rights reserved.</p>
          <p>Assessments reflect observations at scan time and do not guarantee immunity from future attacks.</p>
        </div>
      </div>
    </footer>
  );
}
