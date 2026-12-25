import { useEffect, useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Download, Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { DashboardOverview, DomainItem, FindingItem } from '../types';
import { FindingDetailDrawer } from './FindingDetailDrawer';

interface DashboardViewProps {
  domains: DomainItem[];
  onAddDomainClick: (url?: string) => void;
  onVerifyDomainClick: (domain: DomainItem) => void;
  onStartScan: (domain: DomainItem) => void;
  onDomainDeleted: (domainId: string) => void;
  onOpenScan: (scanId: string) => void;
}

export function DashboardView({
  domains,
  onAddDomainClick,
  onVerifyDomainClick,
  onStartScan,
  onDomainDeleted,
  onOpenScan,
}: DashboardViewProps) {
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [newUrl, setNewUrl] = useState('');

  // Filters
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [moduleFilter, setModuleFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [dateFilter, setDateFilter] = useState<string>('');
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);

  const loadOverview = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.dashboard.overview();
      setOverview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load dashboard.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadOverview();
  }, [domains.length]);

  const severityChartData = useMemo(() => {
    const b = overview?.metrics.severityBreakdown;
    if (!b) return [];
    return [
      { name: 'Critical', count: b.CRITICAL || 0 },
      { name: 'High', count: b.HIGH || 0 },
      { name: 'Medium', count: b.MEDIUM || 0 },
      { name: 'Low', count: b.LOW || 0 },
      { name: 'Info', count: b.INFORMATIONAL || 0 },
    ];
  }, [overview]);

  const modulesAvailable = useMemo(() => {
    const set = new Set((overview?.latestFindings || []).map((f) => f.module));
    return ['ALL', ...Array.from(set)];
  }, [overview]);

  const filteredFindings = useMemo(() => {
    return (overview?.latestFindings || []).filter((f) => {
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (moduleFilter !== 'ALL' && f.module !== moduleFilter) return false;
      if (statusFilter !== 'ALL' && f.status !== statusFilter) return false;
      if (dateFilter && !f.detectedAt.startsWith(dateFilter)) return false;
      return true;
    });
  }, [overview, severityFilter, moduleFilter, statusFilter, dateFilter]);

  const handleDeleteDomain = async (id: string) => {
    try {
      await api.domains.remove(id);
      onDomainDeleted(id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete domain.');
    }
  };

  const m = overview?.metrics;

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-slate-800 pb-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">Security Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            Overview of verified domains, assessment scores, coverage, and actionable findings.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onAddDomainClick(newUrl.trim() || undefined);
            setNewUrl('');
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={newUrl}
            onChange={(e) => setNewUrl(e.target.value)}
            placeholder="https://example.com"
            className="w-56 rounded-md border border-slate-700 bg-[#0B111E] px-3 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <button
            type="submit"
            className="flex items-center gap-1.5 whitespace-nowrap rounded-md bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Add Domain</span>
          </button>
        </form>
      </div>

      {error && (
        <div className="mt-6 rounded-md border border-red-900/70 bg-red-950/30 p-4 text-sm text-red-300">
          {error}
        </div>
      )}

      {/* Primary KPI Grid */}
      <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
          <p className="text-xs text-slate-400">Latest Security Score</p>
          <p className="mt-1.5 font-display text-3xl font-bold text-white tabular-nums">
            {loading ? '—' : m?.latestScore !== null && m?.latestScore !== undefined ? m.latestScore : '—'}
            {m?.latestScore !== null && m?.latestScore !== undefined && (
              <span className="text-sm font-normal text-slate-500"> / 100</span>
            )}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {m?.latestHostname ? `${m.latestHostname} · Coverage ${m.latestCoverage ?? 0}%` : 'No completed scan yet'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
          <p className="text-xs text-slate-400">Verified Domains</p>
          <p className="mt-1.5 font-display text-3xl font-bold text-white tabular-nums">
            {loading ? '—' : m?.verifiedDomains ?? 0}
            <span className="text-sm font-normal text-slate-500"> / {m?.totalDomains ?? 0}</span>
          </p>
          <p className="mt-1 text-xs text-slate-500">Ownership confirmed</p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
          <p className="text-xs text-slate-400">Total Scans</p>
          <p className="mt-1.5 font-display text-3xl font-bold text-white tabular-nums">
            {loading ? '—' : m?.totalScans ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {m?.latestScanDate ? `Last: ${new Date(m.latestScanDate).toLocaleDateString()}` : 'Run your first scan'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-5">
          <p className="text-xs text-slate-400">Actionable Findings</p>
          <p className="mt-1.5 font-display text-3xl font-bold text-white tabular-nums">
            {loading ? '—' : m?.totalOpenFindings ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">
            Crit {m?.severityBreakdown.CRITICAL ?? 0} · High {m?.severityBreakdown.HIGH ?? 0} · Med{' '}
            {m?.severityBreakdown.MEDIUM ?? 0} · Low {m?.severityBreakdown.LOW ?? 0}
          </p>
        </div>
      </div>

      {/* Charts */}
      <div className="mt-6 grid gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-slate-800 bg-[#0B111E] p-6 lg:col-span-7">
          <h2 className="font-display text-sm font-semibold text-white">Scan Score History</h2>
          <p className="mt-0.5 text-xs text-slate-400">Assessment score progression across recent completed scans.</p>
          <div className="mt-5 h-56">
            {overview && overview.historySeries.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={overview.historySeries}>
                  <defs>
                    <linearGradient id="scoreFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="date" stroke="#64748B" fontSize={11} />
                  <YAxis domain={[0, 100]} stroke="#64748B" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#05070B',
                      borderColor: '#334155',
                      fontSize: '12px',
                      color: '#F1F5F9',
                    }}
                  />
                  <Area type="monotone" dataKey="score" stroke="#3B82F6" strokeWidth={2} fill="url(#scoreFill)" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">
                Complete a scan on a verified domain to plot score history.
              </div>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0B111E] p-6 lg:col-span-5">
          <h2 className="font-display text-sm font-semibold text-white">Latest Finding Severity</h2>
          <p className="mt-0.5 text-xs text-slate-400">Actionable FAIL and WARNING items by severity.</p>
          <div className="mt-5 h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData}>
                <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="name" stroke="#64748B" fontSize={11} />
                <YAxis allowDecimals={false} stroke="#64748B" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#05070B',
                    borderColor: '#334155',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Bar dataKey="count" fill="#2563EB" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Domains Table */}
      <section className="mt-8 rounded-xl border border-slate-800 bg-[#0B111E]">
        <div className="border-b border-slate-800 px-6 py-4 flex items-center justify-between">
          <h2 className="font-display text-base font-semibold text-white">Domains &amp; Verification</h2>
          <span className="text-xs text-slate-400">{domains.length} registered</span>
        </div>

        {domains.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-400">
            No domains added yet. Enter a URL above to create a verification challenge.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Domain</th>
                  <th className="px-6 py-3 font-medium">Status</th>
                  <th className="px-6 py-3 font-medium">Method</th>
                  <th className="px-6 py-3 font-medium">Verified At</th>
                  <th className="px-6 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {domains.map((dom) => (
                  <tr key={dom.id} className="hover:bg-slate-800/30">
                    <td className="px-6 py-3.5 font-mono text-xs text-white">{dom.hostname}</td>
                    <td className="px-6 py-3.5 text-xs font-semibold">
                      <span
                        className={
                          dom.status === 'VERIFIED'
                            ? 'text-emerald-400'
                            : dom.status === 'FAILED'
                              ? 'text-amber-400'
                              : 'text-slate-400'
                        }
                      >
                        {dom.status}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-400">{dom.verificationMethod || '—'}</td>
                    <td className="px-6 py-3.5 font-mono text-xs text-slate-400 tabular-nums">
                      {dom.verifiedAt ? new Date(dom.verifiedAt).toLocaleString() : '—'}
                    </td>
                    <td className="px-6 py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onVerifyDomainClick(dom)}
                          className="rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 hover:text-white"
                        >
                          {dom.status === 'VERIFIED' ? 'Details' : 'Verify'}
                        </button>
                        {dom.status === 'VERIFIED' && (
                          <button
                            type="button"
                            onClick={() => onStartScan(dom)}
                            className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500"
                          >
                            Scan Now
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleDeleteDomain(dom.id)}
                          aria-label={`Delete ${dom.hostname}`}
                          className="rounded-md p-1.5 text-slate-500 hover:bg-slate-800 hover:text-red-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Findings Table with Filters */}
      <section className="mt-8 rounded-xl border border-slate-800 bg-[#0B111E]">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 px-6 py-4">
          <div>
            <h2 className="font-display text-base font-semibold text-white">Latest Scan Findings</h2>
            <p className="text-xs text-slate-400">
              {m?.latestHostname ? `Showing results from ${m.latestHostname}` : 'Run a scan to inspect findings'}
            </p>
          </div>
          {m?.latestScanId && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onOpenScan(m.latestScanId!)}
                className="rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white"
              >
                Open Live View
              </button>
              <button
                type="button"
                onClick={() => api.scans.downloadReportPdf(m.latestScanId!, m.latestHostname || 'report')}
                className="flex items-center gap-1.5 rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-700"
              >
                <Download className="h-3.5 w-3.5" />
                <span>PDF</span>
              </button>
            </div>
          )}
        </div>

        {/* Filter Bar */}
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-800/70 bg-[#070B14] px-6 py-3">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-md border border-slate-700 bg-[#0B111E] px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="ALL">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFORMATIONAL">Informational</option>
          </select>

          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            aria-label="Filter by module"
            className="rounded-md border border-slate-700 bg-[#0B111E] px-2.5 py-1.5 text-xs text-slate-200"
          >
            {modulesAvailable.map((mod) => (
              <option key={mod} value={mod}>
                {mod === 'ALL' ? 'All modules' : mod.replace(/_/g, ' ')}
              </option>
            ))}
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by status"
            className="rounded-md border border-slate-700 bg-[#0B111E] px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="ALL">All statuses</option>
            <option value="FAIL">FAIL</option>
            <option value="WARNING">WARNING</option>
            <option value="PASS">PASS</option>
            <option value="ERROR">ERROR</option>
            <option value="NOT_TESTED">NOT_TESTED</option>
          </select>

          <input
            type="date"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
            aria-label="Filter by scan date"
            className="rounded-md border border-slate-700 bg-[#0B111E] px-2.5 py-1.5 text-xs text-slate-200"
          />

          {(severityFilter !== 'ALL' || moduleFilter !== 'ALL' || statusFilter !== 'ALL' || dateFilter) && (
            <button
              type="button"
              onClick={() => {
                setSeverityFilter('ALL');
                setModuleFilter('ALL');
                setStatusFilter('ALL');
                setDateFilter('');
              }}
              className="text-xs text-blue-400 hover:underline"
            >
              Reset filters
            </button>
          )}
        </div>

        {filteredFindings.length === 0 ? (
          <div className="px-6 py-10 text-center text-sm text-slate-400">
            No findings match the current filter criteria.
          </div>
        ) : (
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
                {filteredFindings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    className="cursor-pointer hover:bg-slate-800/40"
                  >
                    <td className="px-6 py-3 font-mono text-xs text-slate-400 whitespace-nowrap">{f.checkId}</td>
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
                    <td className="px-6 py-3 font-mono text-xs text-slate-300 whitespace-nowrap">{f.status}</td>
                    <td className="px-6 py-3 text-xs text-slate-400 whitespace-nowrap">
                      {f.workflowState.replace(/_/g, ' ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <FindingDetailDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onUpdated={(updated) => {
          setSelectedFinding(updated);
          setOverview((prev) =>
            prev
              ? {
                  ...prev,
                  latestFindings: prev.latestFindings.map((item) =>
                    item.id === updated.id ? updated : item
                  ),
                }
              : prev
          );
        }}
      />
    </div>
  );
}
