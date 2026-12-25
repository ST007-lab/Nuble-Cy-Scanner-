import type {
  AdminOverview,
  DashboardOverview,
  DomainItem,
  FindingItem,
  ScanComparison,
  ScanJob,
  User,
  VerificationMethod,
  WorkflowState,
} from './types';

// Session Bearer token is kept strictly in JS memory (never written to localStorage or sessionStorage).
let memoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init.headers as Record<string, string>) || {}),
  };
  if (memoryToken) {
    headers.Authorization = `Bearer ${memoryToken}`;
  }

  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body?.error) msg = body.error;
    } catch {
      // Ignore parse failure
    }
    throw new ApiError(msg, res.status);
  }
  return (await res.json()) as T;
}

export const api = {
  auth: {
    status: () => request<{ adminSetupRequired: boolean; geminiConfigured: boolean }>('/api/auth/status'),
    register: (data: { email: string; fullName: string; password: string }) =>
      request<{ user: User; token: string; expiresAt: string }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify(data),
      }),
    login: (data: { email: string; password: string }) =>
      request<{ user: User; token: string; expiresAt: string }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify(data),
      }),
    bootstrapAdmin: (data: { email: string; fullName: string; password: string }) =>
      request<{ user: User; token: string; expiresAt: string }>('/api/auth/bootstrap-admin', {
        method: 'POST',
        body: JSON.stringify(data),
      }),
    logout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
    me: () => request<{ user: User }>('/api/auth/me'),
  },

  domains: {
    list: () => request<{ domains: DomainItem[] }>('/api/domains'),
    createChallenge: (url: string) =>
      request<{ domain: DomainItem }>('/api/domains/challenge', {
        method: 'POST',
        body: JSON.stringify({ url }),
      }),
    verify: (params: { url?: string; domainId?: string; method: VerificationMethod }) =>
      request<{ verified: boolean; message: string; domain: DomainItem }>('/api/domains/verify', {
        method: 'POST',
        body: JSON.stringify(params),
      }),
    remove: (id: string) =>
      request<{ ok: boolean }>(`/api/domains/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  },

  scans: {
    start: (params: { url?: string; domainId?: string; dkimSelector?: string }) =>
      request<{ scan: ScanJob }>('/api/scans', {
        method: 'POST',
        body: JSON.stringify(params),
      }),
    get: (id: string) =>
      request<{
        scan: ScanJob;
        modules: Array<{
          moduleName: string;
          status: string;
          durationMs: number;
          checksRun: number;
          summary: string;
          executedAt: string;
        }>;
      }>(`/api/scans/${encodeURIComponent(id)}`),
    cancel: (id: string) =>
      request<{ cancelled: boolean }>(`/api/scans/${encodeURIComponent(id)}/cancel`, {
        method: 'POST',
      }),
    findings: (id: string) =>
      request<{ findings: FindingItem[] }>(`/api/scans/${encodeURIComponent(id)}/findings`),
    updateFindingStatus: (findingId: string, workflowState: WorkflowState, note?: string) =>
      request<{ finding: FindingItem }>(`/api/scans/findings/${encodeURIComponent(findingId)}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ workflowState, note }),
      }),
    history: (domainId?: string) =>
      request<{ scans: ScanJob[] }>(
        `/api/scans/history${domainId ? `?domainId=${encodeURIComponent(domainId)}` : ''}`
      ),
    compare: (baseScanId: string, compareScanId: string) =>
      request<ScanComparison>(
        `/api/scans/compare?baseScanId=${encodeURIComponent(baseScanId)}&compareScanId=${encodeURIComponent(compareScanId)}`
      ),
    downloadReportPdf: async (scanId: string, hostname: string) => {
      const headers: Record<string, string> = {};
      if (memoryToken) headers.Authorization = `Bearer ${memoryToken}`;
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/report`, { headers });
      if (!res.ok) {
        let msg = 'Unable to download PDF report.';
        try {
          const j = (await res.json()) as { error?: string };
          if (j.error) msg = j.error;
        } catch {
          // ignore
        }
        throw new ApiError(msg, res.status);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nuble-cy-scanner-${hostname}-${scanId.slice(0, 10)}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    },
  },

  dashboard: {
    overview: () => request<DashboardOverview>('/api/dashboard/overview'),
  },

  admin: {
    overview: () => request<AdminOverview>('/api/admin/overview'),
    updateAbuseStatus: (id: string, status: string) =>
      request<{ ok: boolean }>(`/api/admin/abuse-reports/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      }),
  },

  abuse: {
    submit: (data: { reporterEmail?: string; targetDomain: string; description: string }) =>
      request<{ id: string; ok: boolean }>('/api/abuse-reports', {
        method: 'POST',
        body: JSON.stringify(data),
      }),
  },
};
