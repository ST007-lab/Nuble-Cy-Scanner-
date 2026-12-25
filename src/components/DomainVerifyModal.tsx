import { useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { api } from '../api';
import type { DomainItem, VerificationMethod } from '../types';

interface DomainVerifyModalProps {
  open: boolean;
  domain: DomainItem | null;
  onClose: () => void;
  onDomainUpdated: (domain: DomainItem) => void;
  onStartScan: (domain: DomainItem) => void;
}

export function DomainVerifyModal({
  open,
  domain,
  onClose,
  onDomainUpdated,
  onStartScan,
}: DomainVerifyModalProps) {
  const [method, setMethod] = useState<VerificationMethod>('DNS_TXT');
  const [checking, setChecking] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  if (!open || !domain) return null;

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  const handleVerify = async () => {
    setChecking(true);
    setFeedback(null);
    try {
      const res = await api.domains.verify({ domainId: domain.id, method });
      onDomainUpdated(res.domain);
      setFeedback({ ok: res.verified, text: res.message });
    } catch (err) {
      setFeedback({ ok: false, text: err instanceof Error ? err.message : 'Verification failed.' });
    } finally {
      setChecking(false);
    }
  };

  const isVerified = domain.status === 'VERIFIED';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="verify-domain-title"
    >
      <div className="relative max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-xl border border-slate-800 bg-[#0B111E] p-7 animate-subtle-in">
        <button
          type="button"
          onClick={onClose}
          className="absolute right-4 top-4 rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-white"
          aria-label="Close verification modal"
        >
          <X className="h-4 w-4" />
        </button>

        <p className="text-xs font-medium text-blue-400">Domain Ownership Verification</p>
        <h2 id="verify-domain-title" className="mt-1.5 font-display text-xl font-semibold text-white">
          {domain.hostname}
        </h2>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span className={isVerified ? 'font-semibold text-emerald-400' : domain.status === 'FAILED' ? 'font-semibold text-amber-400' : 'text-slate-300'}>
            Status: {domain.status}
          </span>
          {domain.verifiedAt && (
            <>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                Verified {new Date(domain.verifiedAt).toLocaleString()}
              </span>
            </>
          )}
          {domain.verificationMethod && (
            <>
              <span aria-hidden="true">·</span>
              <span>Method: {domain.verificationMethod}</span>
            </>
          )}
        </div>

        {/* Method Tabs */}
        <div className="mt-6 flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070B] p-1">
          <button
            type="button"
            onClick={() => {
              setMethod('DNS_TXT');
              setFeedback(null);
            }}
            className={`flex-1 rounded-md px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap ${
              method === 'DNS_TXT' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            DNS TXT Record
          </button>
          <button
            type="button"
            onClick={() => {
              setMethod('FILE');
              setFeedback(null);
            }}
            className={`flex-1 rounded-md px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap ${
              method === 'FILE' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Verification File
          </button>
        </div>

        {method === 'DNS_TXT' ? (
          <div className="mt-5 space-y-4 text-sm text-slate-300">
            <p className="leading-relaxed text-slate-400">
              Add the following TXT record to your domain DNS zone, wait for propagation, then click Verify Now.
            </p>
            <div className="rounded-lg border border-slate-800 bg-[#05070B] p-4 space-y-3">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <p className="text-[11px] text-slate-500">Host / Name</p>
                  <p className="mt-0.5 break-all font-mono text-xs text-white">
                    {domain.instructions.dnsTxt.host}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('host', domain.instructions.dnsTxt.host)}
                  className="shrink-0 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white flex items-center gap-1"
                >
                  {copiedKey === 'host' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedKey === 'host' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <div className="border-t border-slate-800/80 pt-3 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-[11px] text-slate-500">TXT Value</p>
                  <p className="mt-0.5 break-all font-mono text-xs text-blue-300">
                    {domain.instructions.dnsTxt.value}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('txt', domain.instructions.dnsTxt.value)}
                  className="shrink-0 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white flex items-center gap-1"
                >
                  {copiedKey === 'txt' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedKey === 'txt' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
            <p className="text-xs text-slate-500">
              You may also place the same TXT value on the root domain ({domain.instructions.dnsTxt.alternateHost}).
            </p>
          </div>
        ) : (
          <div className="mt-5 space-y-4 text-sm text-slate-300">
            <p className="leading-relaxed text-slate-400">
              Host a plain-text file at the exact URL below containing the verification string, then click Verify Now.
            </p>
            <div className="rounded-lg border border-slate-800 bg-[#05070B] p-4 space-y-3">
              <div className="flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-[11px] text-slate-500">Required URL</p>
                  <p className="mt-0.5 break-all font-mono text-xs text-white">
                    {domain.instructions.file.url}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('url', domain.instructions.file.url)}
                  className="shrink-0 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white flex items-center gap-1"
                >
                  {copiedKey === 'url' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedKey === 'url' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <div className="border-t border-slate-800/80 pt-3 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-[11px] text-slate-500">File Content</p>
                  <p className="mt-0.5 break-all font-mono text-xs text-blue-300">
                    {domain.instructions.file.content}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('content', domain.instructions.file.content)}
                  className="shrink-0 rounded-md border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white flex items-center gap-1"
                >
                  {copiedKey === 'content' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedKey === 'content' ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {(feedback || domain.verificationError) && (
          <div
            className={`mt-5 rounded-md border px-3.5 py-2.5 text-xs leading-relaxed ${
              feedback?.ok || isVerified
                ? 'border-emerald-800/70 bg-emerald-950/30 text-emerald-300'
                : 'border-amber-800/70 bg-amber-950/30 text-amber-200'
            }`}
          >
            {feedback?.text || domain.verificationError}
          </div>
        )}

        <div className="mt-6 flex flex-wrap items-center justify-end gap-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-700 px-4 py-2 text-xs font-semibold text-slate-200 hover:border-slate-500 hover:text-white"
          >
            Close
          </button>
          <button
            type="button"
            disabled={checking}
            onClick={handleVerify}
            className="rounded-md bg-slate-800 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700 disabled:opacity-60"
          >
            {checking ? 'Checking...' : 'Verify Now'}
          </button>
          {isVerified && (
            <button
              type="button"
              onClick={() => onStartScan(domain)}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
            >
              Start Security Scan
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
