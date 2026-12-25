import { useEffect, useState } from 'react';
import { api } from '../api';
import type { AdminOverview } from '../types';

export function AdminDashboardView() {
  const [data, setData] = useState<AdminOverview | null>(null);
  const [tab, setTab] = useState<'overview' | 'users' | 'domains' | 'scans' | 'health' | 'abuse' | 'audit'>('overview');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.admin.overview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load administrator console.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleAbuseStatus = async (id: string, status: string) => {
    try {
      await api.admin.updateAbuseStatus(id, status);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update abuse report.');
    }
  };

  if (loading) {
    return <div className="mx-auto max-w-7xl px-6 py-16 text-sm text-slate-400">Loading administrator console...</div>;
  }

  if (error || !data) {
    return (
      <div className="mx-auto max-w-4xl px-6 py-16">
        <div className="rounded-lg border border-red-900/70 bg-red-950/30 p-6 text-sm text-red-300">
          {error || 'Administrator access is required.'}
        </div>
      </div>
    );
  }

  const tabs: Array<{ id: typeof tab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'users', label: 'Users' },
    { id: 'domains', label: 'Domains' },
    { id: 'scans', label: 'Scan Jobs' },
    { id: 'health', label: 'Module Health' },
    { id: 'abuse', label: 'Abuse Reports' },
    { id: 'audit', label: 'Audit Logs' },
  ];

  return (
    <div className="mx-auto max-w-7xl px-6 py-10">
      <div className="border-b border-slate-800 pb-6">
        <p className="text-xs font-medium text-blue-400">Protected Administrator Console</p>
        <h1 className="mt-1 font-display text-2xl font-bold text-white">Platform Operations</h1>
      </div>

      {/* Summary KPIs */}
      <div className="mt-6 grid gap-4 sm:grid-cols-3 lg:grid-cols-6">
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-4">
          <p className="text-xs text-slate-400">Users</p>
          <p className="mt-1 font-display text-2xl font-bold text-white tabular-nums">{data.summary.totalUsers}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-4">
          <p className="text-xs text-slate-400">Verified Domains</p>
          <p className="mt-1 font-display text-2xl font-bold text-white tabular-nums">
            {data.summary.verifiedDomains}/{data.summary.totalDomains}
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-4">
          <p className="text-xs text-slate-400">Total Scans</p>
          <p className="mt-1 font-display text-2xl font-bold text-white tabular-nums">{data.summary.totalScans}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-4">
          <p className="text-xs text-slate-400">Failed Scans</p>
          <p className="mt-1 font-display text-2xl font-bold text-red-400 tabular-nums">{data.summary.failedScans}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-4">
          <p className="text-xs text-slate-400">Open Abuse</p>
          <p className="mt-1 font-display text-2xl font-bold text-amber-400 tabular-nums">
            {data.summary.openAbuseReports}
          </p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-4">
          <p className="text-xs text-slate-400">Process RSS</p>
          <p className="mt-1 font-display text-2xl font-bold text-white tabular-nums">{data.resources.rssMb} MB</p>
        </div>
      </div>

      {/* Tabs */}
      <div className="mt-8 flex flex-wrap gap-1 rounded-lg border border-slate-800 bg-[#070B14] p-1">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`whitespace-nowrap rounded-md px-3.5 py-2 text-xs font-semibold transition-colors ${
              tab === t.id ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="mt-6 rounded-xl border border-slate-800 bg-[#0B111E] overflow-hidden">
        {tab === 'overview' && (
          <div className="grid gap-6 p-6 md:grid-cols-2">
            <div>
              <h2 className="font-display text-sm font-semibold text-white">Runtime Resources</h2>
              <dl className="mt-3 space-y-2 text-xs font-mono text-slate-300 tabular-nums">
                <div className="flex justify-between border-b border-slate-800/70 pb-1.5">
                  <dt className="text-slate-500">Node Version</dt>
                  <dd>{data.resources.nodeVersion}</dd>
                </div>
                <div className="flex justify-between border-b border-slate-800/70 pb-1.5">
                  <dt className="text-slate-500">Uptime</dt>
                  <dd>{data.resources.uptimeSeconds}s</dd>
                </div>
                <div className="flex justify-between border-b border-slate-800/70 pb-1.5">
                  <dt className="text-slate-500">Heap Used</dt>
                  <dd>{data.resources.heapUsedMb} MB</dd>
                </div>
                <div className="flex justify-between border-b border-slate-800/70 pb-1.5">
                  <dt className="text-slate-500">System Free / Total</dt>
                  <dd>
                    {data.resources.freeSystemMemMb} / {data.resources.totalSystemMemMb} MB
                  </dd>
                </div>
              </dl>
            </div>
            <div>
              <h2 className="font-display text-sm font-semibold text-white">External API Usage</h2>
              {data.apiUsage.length === 0 ? (
                <p className="mt-3 text-xs text-slate-500">No external API calls recorded yet.</p>
              ) : (
                <div className="mt-3 space-y-2 text-xs font-mono text-slate-300 tabular-nums">
                  {data.apiUsage.map((a) => (
                    <div key={a.service} className="flex justify-between border-b border-slate-800/70 pb-1.5">
                      <span>{a.service}</span>
                      <span>
                        {a.calls} calls · {a.errors} err · {a.avg_latency_ms}ms avg
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === 'users' && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3">Email</th>
                  <th className="px-6 py-3">Name</th>
                  <th className="px-6 py-3">Role</th>
                  <th className="px-6 py-3">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.users.map((u) => (
                  <tr key={String(u.id)}>
                    <td className="px-6 py-3 font-mono text-white">{String(u.email)}</td>
                    <td className="px-6 py-3 text-slate-300">{String(u.full_name)}</td>
                    <td className="px-6 py-3 font-semibold text-blue-400">{String(u.role)}</td>
                    <td className="px-6 py-3 font-mono text-slate-400">
                      {new Date(String(u.created_at)).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'domains' && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3">Hostname</th>
                  <th className="px-6 py-3">Owner</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3">Method</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.domains.map((d) => (
                  <tr key={String(d.id)}>
                    <td className="px-6 py-3 font-mono text-white">{String(d.hostname)}</td>
                    <td className="px-6 py-3 text-slate-400">{String(d.owner_email)}</td>
                    <td className="px-6 py-3 text-slate-200">{String(d.status)}</td>
                    <td className="px-6 py-3 text-slate-400">{String(d.verification_method || '—')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'scans' && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3">Domain</th>
                  <th className="px-6 py-3">Owner</th>
                  <th className="px-6 py-3">Status</th>
                  <th className="px-6 py-3 text-right">Score</th>
                  <th className="px-6 py-3">AI Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.scans.map((s) => (
                  <tr key={String(s.id)}>
                    <td className="px-6 py-3 font-mono text-white">{String(s.hostname)}</td>
                    <td className="px-6 py-3 text-slate-400">{String(s.owner_email)}</td>
                    <td className="px-6 py-3 text-slate-200">{String(s.status)}</td>
                    <td className="px-6 py-3 text-right font-mono tabular-nums text-white">
                      {s.security_score !== null ? String(s.security_score) : '—'}
                    </td>
                    <td className="px-6 py-3 text-slate-400">{String(s.ai_status)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'health' && (
          <div className="overflow-x-auto">
            {data.moduleHealth.length === 0 ? (
              <p className="px-6 py-10 text-xs text-slate-500">No module executions recorded yet.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="px-6 py-3">Module</th>
                    <th className="px-6 py-3 text-right">Runs</th>
                    <th className="px-6 py-3 text-right">Errors</th>
                    <th className="px-6 py-3 text-right">Avg Duration</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.moduleHealth.map((h) => (
                    <tr key={h.module_name}>
                      <td className="px-6 py-3 font-mono text-white">{h.module_name}</td>
                      <td className="px-6 py-3 text-right tabular-nums text-slate-300">{h.total_runs}</td>
                      <td className="px-6 py-3 text-right tabular-nums text-red-400">{h.error_runs}</td>
                      <td className="px-6 py-3 text-right font-mono tabular-nums text-slate-400">
                        {h.avg_duration_ms}ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'abuse' && (
          <div className="overflow-x-auto">
            {data.abuseReports.length === 0 ? (
              <p className="px-6 py-10 text-xs text-slate-500">No abuse reports submitted.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="px-6 py-3">Target Domain</th>
                    <th className="px-6 py-3">Description</th>
                    <th className="px-6 py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.abuseReports.map((r) => (
                    <tr key={r.id}>
                      <td className="px-6 py-3 font-mono text-white">{r.target_domain}</td>
                      <td className="px-6 py-3 text-slate-300 max-w-md">{r.description}</td>
                      <td className="px-6 py-3">
                        <select
                          value={r.status}
                          onChange={(e) => handleAbuseStatus(r.id, e.target.value)}
                          className="rounded border border-slate-700 bg-[#05070B] px-2 py-1 text-xs text-white"
                        >
                          <option value="OPEN">OPEN</option>
                          <option value="REVIEWING">REVIEWING</option>
                          <option value="RESOLVED">RESOLVED</option>
                          <option value="DISMISSED">DISMISSED</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'audit' && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3">Timestamp</th>
                  <th className="px-6 py-3">Action</th>
                  <th className="px-6 py-3">Actor</th>
                  <th className="px-6 py-3">Resource</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.auditLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="px-6 py-3 font-mono text-slate-400 whitespace-nowrap">
                      {new Date(l.createdAt).toLocaleString()}
                    </td>
                    <td className="px-6 py-3 font-mono text-white">{l.action}</td>
                    <td className="px-6 py-3 text-slate-400">{l.actorEmail || 'system'}</td>
                    <td className="px-6 py-3 font-mono text-slate-400">
                      {l.resourceType} {l.resourceId || ''}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
