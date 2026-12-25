import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Clock, Download, Loader2, RefreshCw, XCircle } from 'lucide-react';
import { api } from '../api';
import type { FindingItem, ScanJob } from '../types';
import { FindingDetailDrawer } from './FindingDetailDrawer';

interface LiveScanViewProps {
  scanId: string | null;
  onRetryScan: (targetUrl: string) => void;
  onBackToDashboard: () => void;
}

export function LiveScanView({ scanId, onRetryScan, onBackToDashboard }: LiveScanViewProps) {
  const [scan, setScan] = useState<ScanJob | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    if (!scanId) return;
    let active = true;
    let timer: number | undefined;

    const poll = async () => {
      try {
        const res = await api.scans.get(scanId);
        if (!active) return;
        setScan(res.scan);
        setError(null);

        const isTerminal =
          res.scan.status === 'COMPLETED' ||
          res.scan.status === 'COMPLETED_PARTIAL' ||
          res.scan.status === 'FAILED' ||
          res.scan.status === 'CANCELLED';

        if (isTerminal || res.scan.securityScore !== null) {
          const fRes = await api.scans.findings(scanId);
          if (active) setFindings(fRes.findings);
        }

        if (!isTerminal) {
          timer = window.setTimeout(poll, 1200);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to fetch scan status.');
      }
    };

    poll();
    return () => {
      active = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [scanId]);

  const handleCancel = async () => {
    if (!scanId) return;
    try {
      await api.scans.cancel(scanId);
      const res = await api.scans.get(scanId);
      setScan(res.scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cancel request failed.');
    }
  };

  const handleDownloadPdf = async () => {
    if (!scan) return;
    setDownloading(true);
    try {
      await api.scans.downloadReportPdf(scan.id, scan.hostname);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'PDF download failed.');
    } finally {
      setDownloading(false);
    }
  };

  if (!scanId) {
    return (
      <div className="mx-auto max-w-4xl px-6 py-20 text-center">
        <h1 className="font-display text-2xl font-bold text-white">No Active Scan Selected</h1>
        <p className="mt-2 text-sm text-slate-400">
          Launch a scan on a verified domain from the landing page or dashboard to follow live progress.
        </p>
        <button
          type="button"
          onClick={onBackToDashboard}
          className="mt-6 rounded-md bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-blue-500"
        >
          Go to Dashboard
        </button>
      </div>
    );
  }

  const isRunning = scan?.status === 'QUEUED' || scan?.status === 'RUNNING';
  const isFinished =
    scan?.status === 'COMPLETED' || scan?.status === 'COMPLETED_PARTIAL';

  const stageIcon = (status: string) => {
    switch (status) {
      case 'COMPLETED':
        return <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />;
      case 'WARNING':
        return <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />;
      case 'FAILED':
        return <XCircle className="h-4 w-4 text-red-400 shrink-0" />;
      case 'RUNNING':
        return <Loader2 className="h-4 w-4 text-blue-400 animate-spin shrink-0" />;
      default:
        return <Clock className="h-4 w-4 text-slate-600 shrink-0" />;
    }
  };

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-6">
        <div>
          <p className="text-xs font-medium text-blue-400">Live Assessment</p>
          <h1 className="mt-1 font-display text-2xl font-bold text-white">
            {scan?.hostname || 'Loading scan...'}
          </h1>
          {scan && (
            <p className="mt-1.5 font-mono text-xs text-slate-400">
              {scan.id} · Status: {scan.status} · Started:{' '}
              {scan.startedAt ? new Date(scan.startedAt).toLocaleTimeString() : 'Queued'}
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {isRunning && (
            <button
              type="button"
              onClick={handleCancel}
              className="rounded-md border border-red-800/80 bg-red-950/30 px-4 py-2 text-xs font-semibold text-red-300 hover:bg-red-950/60"
            >
              Cancel Scan
            </button>
          )}
          {scan && !isRunning && (
            <button
              type="button"
              onClick={() => onRetryScan(scan.targetUrl)}
              className="flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:border-slate-500"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Re-run Scan</span>
            </button>
          )}
          {isFinished && (
            <button
              type="button"
              disabled={downloading}
              onClick={handleDownloadPdf}
              className="flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-60"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{downloading ? 'Preparing PDF...' : 'Download PDF Report'}</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="mt-6 rounded-md border border-red-900/70 bg-red-950/30 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {scan?.aiNotice && (
        <div className="mt-6 rounded-md border border-amber-800/70 bg-amber-950/30 p-4 text-xs leading-relaxed text-amber-200">
          {scan.aiNotice}
        </div>
      )}

      {/* Score Strip when computed */}
      {scan?.scoreBreakdown && (
        <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
            <p className="text-xs text-slate-400">Security Score</p>
            <p className="mt-1 font-display text-3xl font-bold text-white tabular-nums">
              {scan.scoreBreakdown.overallScore}
              <span className="text-sm font-normal text-slate-500"> / 100</span>
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
            <p className="text-xs text-slate-400">Scan Coverage</p>
            <p className="mt-1 font-display text-3xl font-bold text-white tabular-nums">
              {scan.scoreBreakdown.coveragePercent}%
            </p>
            <p className="mt-0.5 text-[11px] text-slate-500 tabular-nums">
              {scan.scoreBreakdown.testedModules} of {scan.scoreBreakdown.totalModules} modules tested
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
            <p className="text-xs text-slate-400">Critical / High</p>
            <p className="mt-1 font-display text-3xl font-bold text-orange-400 tabular-nums">
              {(scan.scoreBreakdown.severityCounts.CRITICAL || 0) +
                (scan.scoreBreakdown.severityCounts.HIGH || 0)}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
            <p className="text-xs text-slate-400">Medium / Low</p>
            <p className="mt-1 font-display text-3xl font-bold text-amber-300 tabular-nums">
              {(scan.scoreBreakdown.severityCounts.MEDIUM || 0) +
                (scan.scoreBreakdown.severityCounts.LOW || 0)}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
            <p className="text-xs text-slate-400">Checks Recorded</p>
            <p className="mt-1 font-display text-3xl font-bold text-white tabular-nums">
              {findings.length}
            </p>
          </div>
        </div>
      )}

      {/* 13 Real Backend Stages */}
      <section className="mt-8 rounded-xl border border-slate-800 bg-[#0B111E]">
        <div className="border-b border-slate-800 px-6 py-4">
          <h2 className="font-display text-base font-semibold text-white">
            Inspection Pipeline (13 Stages)
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Statuses reflect live backend execution records — no simulated percentages.
          </p>
        </div>

        <ol className="divide-y divide-slate-800/80">
          {(scan?.stages || []).map((stage, idx) => (
            <li key={stage.id} className="flex flex-wrap items-center justify-between gap-4 px-6 py-3.5">
              <div className="flex items-center gap-3 min-w-0">
                <span className="font-mono text-xs text-slate-500 tabular-nums w-5">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                {stageIcon(stage.status)}
                <div className="min-w-0">
                  <p className="text-sm font-medium text-white">{stage.label}</p>
                  <p className="truncate text-xs text-slate-400 max-w-xl">{stage.message}</p>
                </div>
              </div>
              <div className="flex items-center gap-4 text-xs font-mono text-slate-400 tabular-nums shrink-0">
                <span>{stage.status}</span>
                {stage.durationMs !== null && <span>{stage.durationMs}ms</span>}
              </div>
            </li>
          ))}
        </ol>
      </section>

      {/* Findings List */}
      {findings.length > 0 && (
        <section className="mt-8 rounded-xl border border-slate-800 bg-[#0B111E]">
          <div className="border-b border-slate-800 px-6 py-4 flex items-center justify-between">
            <h2 className="font-display text-base font-semibold text-white">Detected Findings</h2>
            <span className="text-xs text-slate-400">Click any row for evidence &amp; Gemini explanation</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">ID</th>
                  <th className="px-6 py-3 font-medium">Finding</th>
                  <th className="px-6 py-3 font-medium">Module</th>
                  <th className="px-6 py-3 font-medium">Severity</th>
                  <th className="px-6 py-3 font-medium">Status</th>
                  <th className="px-6 py-3 font-medium">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {findings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/40"
                  >
                    <td className="px-6 py-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                      {f.checkId}
                    </td>
                    <td className="px-6 py-3 font-medium text-white">{f.title}</td>
                    <td className="px-6 py-3 text-xs text-slate-400 whitespace-nowrap">
                      {f.module.replace(/_/g, ' ')}
                    </td>
                    <td className="px-6 py-3 text-xs font-semibold whitespace-nowrap">
                      <span
                        className={
                          f.severity === 'CRITICAL'
                            ? 'text-red-400'
                            : f.severity === 'HIGH'
                              ? 'text-orange-400'
                              : f.severity === 'MEDIUM'
                                ? 'text-amber-400'
                                : f.severity === 'LOW'
                                  ? 'text-blue-400'
                                  : 'text-slate-400'
                        }
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-6 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">
                      {f.status}
                    </td>
                    <td className="px-6 py-3 text-xs text-slate-400 whitespace-nowrap">
                      {f.workflowState.replace(/_/g, ' ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <FindingDetailDrawer
        finding={selectedFinding}
        aiNotice={scan?.aiNotice}
        onClose={() => setSelectedFinding(null)}
        onUpdated={(updated) => {
          setSelectedFinding(updated);
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
        }}
      />
    </div>
  );
}
