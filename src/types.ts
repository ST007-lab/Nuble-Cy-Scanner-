export type UserRole = 'USER' | 'ADMIN';
export type DomainStatus = 'PENDING' | 'VERIFIED' | 'FAILED' | 'REVOKED';
export type VerificationMethod = 'DNS_TXT' | 'FILE';
export type CheckStatus = 'PASS' | 'FAIL' | 'WARNING' | 'NOT_TESTED' | 'ERROR';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type WorkflowState =
  | 'OPEN'
  | 'ACKNOWLEDGED'
  | 'RESOLVED_AWAITING_VERIFICATION'
  | 'REOPENED'
  | 'NEEDS_MANUAL_REVIEW'
  | 'RESOLVED_VERIFIED';

export interface User {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface DomainItem {
  id: string;
  hostname: string;
  canonicalUrl: string;
  status: DomainStatus;
  verificationMethod: VerificationMethod | null;
  verificationToken: string;
  verificationError: string | null;
  verifiedAt: string | null;
  createdAt: string;
  updatedAt: string;
  instructions: {
    dnsTxt: {
      type: string;
      host: string;
      alternateHost: string;
      value: string;
    };
    file: {
      url: string;
      path: string;
      content: string;
    };
  };
}

export interface ScanStageState {
  id: string;
  label: string;
  status: 'PENDING' | 'RUNNING' | 'COMPLETED' | 'WARNING' | 'FAILED' | 'SKIPPED';
  message: string;
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
}

export interface GeminiExplanation {
  simpleExplanation: string;
  technicalExplanation: string;
  whyItMatters: string;
  potentialImpact: string;
  recommendedRemediation: string;
  verificationInstructions: string;
  generatedAt: string;
  model: string;
}

export interface FindingItem {
  id: string;
  scanId: string;
  domainId: string;
  fingerprint: string;
  checkId: string;
  module: string;
  title: string;
  category: string;
  status: CheckStatus;
  severity: Severity;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  workflowState: WorkflowState;
  technicalDescription: string;
  evidence: Record<string, unknown>;
  affectedUrl: string;
  remediationSummary: string;
  aiExplanation: GeminiExplanation | null;
  detectedAt: string;
  updatedAt: string;
}

export interface ScoreBreakdown {
  overallScore: number;
  coveragePercent: number;
  testedModules: number;
  totalModules: number;
  deductions: Array<{
    checkId: string;
    title: string;
    severity: Severity;
    category: string;
    confidence: string;
    pointsDeducted: number;
  }>;
  severityCounts: Record<Severity, number>;
  formulaDescription: string;
}

export interface ScanJob {
  id: string;
  domainId: string;
  targetUrl: string;
  hostname: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'COMPLETED_PARTIAL' | 'FAILED' | 'CANCELLED';
  currentStage: string;
  stages: ScanStageState[];
  securityScore: number | null;
  scoreBreakdown: ScoreBreakdown | null;
  coveragePercent: number | null;
  findingsSummary: {
    total: number;
    actionable: number;
    passed: number;
    errors: number;
    notTested: number;
    severityCounts: Record<Severity, number>;
  } | null;
  aiStatus: string;
  aiNotice: string | null;
  errorMessage: string | null;
  dkimSelector: string | null;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface DashboardOverview {
  metrics: {
    totalDomains: number;
    verifiedDomains: number;
    totalScans: number;
    latestScore: number | null;
    latestCoverage: number | null;
    latestScanDate: string | null;
    latestHostname: string | null;
    latestScanId: string | null;
    totalOpenFindings: number;
    severityBreakdown: Record<Severity, number>;
  };
  historySeries: Array<{
    id: string;
    date: string;
    hostname: string;
    score: number;
    coverage: number;
  }>;
  latestFindings: FindingItem[];
}

export interface ScanComparison {
  baseScan: ScanJob;
  compareScan: ScanJob;
  scoreDelta: number | null;
  newFindings: FindingItem[];
  resolvedFindings: FindingItem[];
  reopenedFindings: FindingItem[];
}

export interface AdminOverview {
  summary: {
    totalUsers: number;
    verifiedDomains: number;
    totalDomains: number;
    totalScans: number;
    failedScans: number;
    openAbuseReports: number;
  };
  users: Array<Record<string, unknown>>;
  domains: Array<Record<string, unknown>>;
  scans: Array<Record<string, unknown>>;
  failedScans: Array<Record<string, unknown>>;
  moduleHealth: Array<{
    module_name: string;
    total_runs: number;
    error_runs: number;
    avg_duration_ms: number;
  }>;
  apiUsage: Array<{
    service: string;
    calls: number;
    errors: number;
    avg_latency_ms: number;
  }>;
  abuseReports: Array<{
    id: string;
    reporter_email: string | null;
    target_domain: string;
    description: string;
    status: string;
    created_at: string;
  }>;
  auditLogs: Array<{
    id: string;
    action: string;
    resourceType: string;
    resourceId: string | null;
    actorEmail: string | null;
    ipAddress: string | null;
    details: Record<string, unknown>;
    createdAt: string;
  }>;
  resources: {
    nodeVersion: string;
    uptimeSeconds: number;
    rssMb: number;
    heapUsedMb: number;
    totalSystemMemMb: number;
    freeSystemMemMb: number;
    loadAverage: number[];
  };
}
