import { useState } from 'react';
import { X } from 'lucide-react';
import { api } from '../api';
import type { FindingItem, WorkflowState } from '../types';

interface FindingDetailDrawerProps {
  finding: FindingItem | null;
  aiNotice?: string | null;
  onClose: () => void;
  onUpdated: (finding: FindingItem) => void;
}

const WORKFLOW_OPTIONS: Array<{ value: WorkflowState; label: string }> = [
  { value: 'OPEN', label: 'Open' },
  { value: 'ACKNOWLEDGED', label: 'Acknowledged' },
  { value: 'RESOLVED_AWAITING_VERIFICATION', label: 'Resolved — awaiting verification' },
  { value: 'REOPENED', label: 'Reopened' },
  { value: 'NEEDS_MANUAL_REVIEW', label: 'Needs manual review' },
];

const SEVERITY_TEXT_CLASS: Record<string, string> = {
  CRITICAL: 'text-red-400',
  HIGH: 'text-orange-400',
  MEDIUM: 'text-amber-400',
  LOW: 'text-blue-400',
  INFORMATIONAL: 'text-slate-400',
};

export function FindingDetailDrawer({ finding, aiNotice, onClose, onUpdated }: FindingDetailDrawerProps) {
  const [aiMode, setAiMode] = useState<'simple' | 'technical'>('simple');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!finding) return null;

  const handleStateChange = async (next: WorkflowState) => {
    setSaving(true);
    setError(null);
    try {
      const res = await api.scans.updateFindingStatus(finding.id, next);
      onUpdated(res.finding);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update finding state.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm" role="dialog" aria-modal="true">
      <div className="relative h-full w-full max-w-2xl overflow-y-auto border-l border-slate-800 bg-[#0B111E] p-7 animate-subtle-in">
        <button
          type="button"
          onClick={onClose}
          className="absolute right-5 top-5 rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-white"
          aria-label="Close finding details"
        >
          <X className="h-4 w-4" />
        </button>

        <div className="pr-10">
          <p className="font-mono text-xs text-slate-400">
            {finding.checkId} · {finding.module.replace(/_/g, ' ')}
          </p>
          <h2 className="mt-2 font-display text-xl font-bold text-white">{finding.title}</h2>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className={`font-semibold ${SEVERITY_TEXT_CLASS[finding.severity] || 'text-slate-300'}`}>
              Severity: {finding.severity}
            </span>
            <span aria-hidden="true">·</span>
            <span>Status: {finding.status}</span>
            <span aria-hidden="true">·</span>
            <span>Category: {finding.category.replace(/_/g, ' ')}</span>
            <span aria-hidden="true">·</span>
            <span>Confidence: {finding.confidence}</span>
          </div>
        </div>

        {/* Workflow State Control */}
        <div className="mt-6 border-t border-slate-800 pt-5">
          <label htmlFor="finding-workflow-state" className="block text-xs font-medium text-slate-400">
            Finding workflow state
          </label>
          <div className="mt-2 flex flex-wrap items-center gap-3">
            {finding.workflowState === 'RESOLVED_VERIFIED' ? (
              <span className="text-sm font-semibold text-emerald-400">
                Resolved (Verified by follow-up scan)
              </span>
            ) : (
              <select
                id="finding-workflow-state"
                disabled={saving}
                value={finding.workflowState}
                onChange={(e) => handleStateChange(e.target.value as WorkflowState)}
                className="rounded-md border border-slate-700 bg-[#05070B] px-3 py-2 text-xs font-medium text-white focus:border-blue-500 focus:outline-none"
              >
                {WORKFLOW_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            )}
            <span className="text-xs text-slate-500">
              A finding is marked fully verified only after a subsequent successful scan confirms it passes.
            </span>
          </div>
          {error && <p className="mt-2 text-xs text-red-400">{error}</p>}
        </div>

        {/* Metadata */}
        <dl className="mt-6 grid gap-4 border-t border-slate-800 pt-5 sm:grid-cols-2 text-xs">
          <div>
            <dt className="text-slate-500">Affected URL</dt>
            <dd className="mt-1 break-all font-mono text-slate-200">{finding.affectedUrl}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Detection Timestamp</dt>
            <dd className="mt-1 font-mono tabular-nums text-slate-200">
              {new Date(finding.detectedAt).toUTCString()}
            </dd>
          </div>
        </dl>

        {/* Technical Description */}
        <section className="mt-6 border-t border-slate-800 pt-5">
          <h3 className="font-display text-sm font-semibold text-white">Technical Description</h3>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">{finding.technicalDescription}</p>
        </section>

        {/* Evidence JSON */}
        <section className="mt-6 border-t border-slate-800 pt-5">
          <h3 className="font-display text-sm font-semibold text-white">Observed Evidence</h3>
          <pre className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-[#05070B] p-4 font-mono text-xs leading-relaxed text-blue-200">
            {JSON.stringify(finding.evidence, null, 2)}
          </pre>
        </section>

        {/* Gemini Explanation */}
        <section className="mt-6 border-t border-slate-800 pt-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-display text-sm font-semibold text-white">Gemini AI Explanation</h3>
            {finding.aiExplanation && (
              <div className="flex items-center gap-1 rounded-md border border-slate-800 bg-[#05070B] p-0.5">
                <button
                  type="button"
                  onClick={() => setAiMode('simple')}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    aiMode === 'simple' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Beginner
                </button>
                <button
                  type="button"
                  onClick={() => setAiMode('technical')}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    aiMode === 'technical' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Technical
                </button>
              </div>
            )}
          </div>

          {finding.aiExplanation ? (
            <div className="mt-4 space-y-4 text-sm leading-relaxed text-slate-300">
              <div>
                <p className="text-xs font-medium text-blue-400">
                  {aiMode === 'simple' ? 'Plain-Language Explanation' : 'Technical Explanation'}
                </p>
                <p className="mt-1">
                  {aiMode === 'simple'
                    ? finding.aiExplanation.simpleExplanation
                    : finding.aiExplanation.technicalExplanation}
                </p>
              </div>
              <div>
                <p className="text-xs font-medium text-blue-400">Why It Matters</p>
                <p className="mt-1">{finding.aiExplanation.whyItMatters}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-blue-400">Potential Impact</p>
                <p className="mt-1">{finding.aiExplanation.potentialImpact}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-blue-400">Recommended Remediation</p>
                <p className="mt-1">{finding.aiExplanation.recommendedRemediation}</p>
              </div>
              <div>
                <p className="text-xs font-medium text-blue-400">How to Verify the Fix</p>
                <p className="mt-1">{finding.aiExplanation.verificationInstructions}</p>
              </div>
            </div>
          ) : (
            <div className="mt-3 rounded-lg border border-slate-800 bg-[#05070B] p-4 text-xs leading-relaxed text-slate-400">
              {aiNotice ||
                (finding.status === 'PASS'
                  ? 'This check passed. AI explanations are generated for actionable findings (FAIL, WARNING, ERROR).'
                  : 'AI explanation unavailable for this finding. Deterministic technical details and remediation are listed below.')}
            </div>
          )}
        </section>

        {/* Deterministic Remediation Summary */}
        <section className="mt-6 border-t border-slate-800 pt-5 pb-4">
          <h3 className="font-display text-sm font-semibold text-white">Remediation Guidance</h3>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">{finding.remediationSummary}</p>
        </section>
      </div>
    </div>
  );
}
