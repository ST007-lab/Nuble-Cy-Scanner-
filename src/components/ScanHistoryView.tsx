import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import { api } from '../api';
import type { ScanComparison, ScanJob } from '../types';

interface ScanHistoryViewProps {
  onOpenScan: (scanId: string) => void;
}

export function ScanHistoryView({ onOpenScan }: ScanHistoryViewProps) {
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [baseId, setBaseId] = useState('');
  const [compareId, setCompareId] = useState('');
  const [comparison, setComparison] = useState<ScanComparison | null>(null);
  const [comparing, setComparing] = useState(false);

  useEffect(() => {
    (async () => {
      setLoading(true);
      try {
        const res = await api.scans.history();
        setScans(res.scans);
        if (res.scans.length >= 2) {
          setBaseId(res.scans[1].id);
          setCompareId(res.scans[0].id);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load scan history.');
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  const handleCompare = async () => {
    if (!baseId || !compareId || baseId === compareId) return;
    setComparing(true);
    setError(null);
    try {
      const res = await api.scans.compare(baseId, compareId);
      setComparison(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to compare scans.');
    } finally {
      setComparing(false);
    }
  };

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      <div className="border-b border-slate-800 pb-6">
        <h1 className="font-display text-2xl font-bold text-white">Scan History &amp; Comparison</h1>
        <p className="mt-1 text-sm text-slate-400">
          Review previous assessments, download PDF reports, and track newly introduced or resolved findings.
        </p>
      </div>

      {error && (
        <div className="mt-6 rounded-md border border-red-900/70 bg-red-950/30 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Comparison Toolbar */}
      {scans.length >= 2 && (
        <section className="mt-6 rounded-xl border border-slate-800 bg-[#0B111E] p-6">
          <h2 className="font-display text-sm font-semibold text-white">Compare Two Assessments</h2>
          <div className="mt-4 flex flex-wrap items-end gap-3">
            <label className="text-xs text-slate-400">
              Baseline scan
              <select
                value={baseId}
                onChange={(e) => setBaseId(e.target.value)}
                className="mt-1 block rounded-md border border-slate-700 bg-[#05070B] px-3 py-2 text-xs text-white"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.hostname} · {new Date(s.createdAt).toLocaleDateString()} · Score {s.securityScore ?? '—'}
                  </option>
                ))}
              </select>
            </label>

            <label className="text-xs text-slate-400">
              Comparison scan
              <select
                value={compareId}
                onChange={(e) => setCompareId(e.target.value)}
                className="mt-1 block rounded-md border border-slate-700 bg-[#05070B] px-3 py-2 text-xs text-white"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.hostname} · {new Date(s.createdAt).toLocaleDateString()} · Score {s.securityScore ?? '—'}
                  </option>
                ))}
              </select>
            </label>

            <button
              type="button"
              disabled={comparing || !baseId || !compareId || baseId === compareId}
              onClick={handleCompare}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
            >
              {comparing ? 'Comparing...' : 'Compare Scans'}
            </button>
          </div>

          {comparison && (
            <div className="mt-6 grid gap-4 border-t border-slate-800 pt-5 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <p className="text-xs text-slate-400">Score Change</p>
                <p
                  className={`mt-1 font-display text-2xl font-bold tabular-nums ${
                    (comparison.scoreDelta ?? 0) > 0
                      ? 'text-emerald-400'
                      : (comparison.scoreDelta ?? 0) < 0
                        ? 'text-red-400'
                        : 'text-white'
                  }`}
                >
                  {comparison.scoreDelta === null
                    ? '—'
                    : comparison.scoreDelta > 0
                      ? `+${comparison.scoreDelta}`
                      : comparison.scoreDelta}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">New Findings</p>
                <p className="mt-1 font-display text-2xl font-bold text-amber-400 tabular-nums">
                  {comparison.newFindings.length}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">Resolved Findings</p>
                <p className="mt-1 font-display text-2xl font-bold text-emerald-400 tabular-nums">
                  {comparison.resolvedFindings.length}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">Reopened Findings</p>
                <p className="mt-1 font-display text-2xl font-bold text-red-400 tabular-nums">
                  {comparison.reopenedFindings.length}
                </p>
              </div>
            </div>
          )}
        </section>
      )}

      {/* History Table */}
      <section className="mt-8 rounded-xl border border-slate-800 bg-[#0B111E]">
        {loading ? (
          <div className="px-6 py-12 text-center text-sm text-slate-400">Loading scan history...</div>
        ) : scans.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-slate-400">
            No scans recorded yet. Verify a domain and run your first assessment.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Date</th>
                  <th className="px-6 py-3 font-medium">Domain</th>
                  <th className="px-6 py-3 font-medium">Status</th>
                  <th className="px-6 py-3 font-medium text-right">Score</th>
                  <th className="px-6 py-3 font-medium text-right">Coverage</th>
                  <th className="px-6 py-3 font-medium text-right">Findings</th>
                  <th className="px-6 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/30">
                    <td className="px-6 py-3.5 font-mono text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {new Date(s.createdAt).toLocaleString()}
                    </td>
                    <td className="px-6 py-3.5 font-mono text-xs text-white">{s.hostname}</td>
                    <td className="px-6 py-3.5 text-xs font-medium text-slate-300">{s.status}</td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs text-white tabular-nums">
                      {s.securityScore ?? '—'}
                    </td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs text-slate-400 tabular-nums">
                      {s.coveragePercent !== null ? `${s.coveragePercent}%` : '—'}
                    </td>
                    <td className="px-6 py-3.5 text-right font-mono text-xs text-slate-300 tabular-nums">
                      {s.findingsSummary?.actionable ?? '—'}
                    </td>
                    <td className="px-6 py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenScan(s.id)}
                          className="rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white"
                        >
                          View
                        </button>
                        {(s.status === 'COMPLETED' || s.status === 'COMPLETED_PARTIAL') && (
                          <button
                            type="button"
                            onClick={() => api.scans.downloadReportPdf(s.id, s.hostname)}
                            className="flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
                          >
                            <Download className="h-3.5 w-3.5" />
                            <span>PDF</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
