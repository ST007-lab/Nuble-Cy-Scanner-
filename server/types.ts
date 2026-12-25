export type UserRole = 'USER' | 'ADMIN';

export type DomainStatus = 'PENDING' | 'VERIFIED' | 'FAILED' | 'REVOKED';
export type VerificationMethod = 'DNS_TXT' | 'FILE';

export type CheckStatus = 'PASS' | 'FAIL' | 'WARNING' | 'NOT_TESTED' | 'ERROR';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW';

export type FindingCategory =
  | 'CONFIRMED_VULNERABILITY'
  | 'SECURITY_MISCONFIGURATION'
  | 'POTENTIAL_RISK'
  | 'INFORMATIONAL_OBSERVATION'
  | 'INCONCLUSIVE_RESULT';

export type WorkflowState =
  | 'OPEN'
  | 'ACKNOWLEDGED'
  | 'RESOLVED_AWAITING_VERIFICATION'
  | 'REOPENED'
  | 'NEEDS_MANUAL_REVIEW'
  | 'RESOLVED_VERIFIED';

export type ScanJobStatus =
  | 'QUEUED'
  | 'RUNNING'
  | 'COMPLETED'
  | 'COMPLETED_PARTIAL'
  | 'FAILED'
  | 'CANCELLED';

export type ScanStageId =
  | 'URL_VALIDATION'
  | 'OWNERSHIP_VERIFICATION'
  | 'DNS_RESOLUTION'
  | 'HTTPS_TLS'
  | 'SECURITY_HEADERS'
  | 'DNS_SECURITY'
  | 'HTTP_CONFIG'
  | 'COOKIE_SECURITY'
  | 'PUBLIC_EXPOSURE'
  | 'VULNERABILITY_INTEL'
  | 'FINDINGS_EVALUATION'
  | 'GEMINI_EXPLANATIONS'
  | 'PDF_REPORT';

export type StageStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'WARNING' | 'FAILED' | 'SKIPPED';

export interface ScanStageState {
  id: ScanStageId;
  label: string;
  status: StageStatus;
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

export interface RawFinding {
  check_id: string;
  module: string;
  title: string;
  category: FindingCategory;
  status: CheckStatus;
  severity: Severity;
  confidence: Confidence;
  technical_description: string;
  evidence: Record<string, unknown>;
  affected_url: string;
  remediation_summary: string;
  timestamp: string;
}

export interface ModuleExecutionResult {
  moduleName: string;
  status: CheckStatus;
  durationMs: number;
  checksRun: number;
  summary: string;
  findings: RawFinding[];
  metadata?: Record<string, unknown>;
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
    category: FindingCategory;
    confidence: Confidence;
    pointsDeducted: number;
  }>;
  severityCounts: Record<Severity, number>;
  formulaDescription: string;
}

export interface UserRecord {
  id: string;
  email: string;
  full_name: string;
  password_hash: string;
  role: UserRole;
  is_active: number;
  created_at: string;
  last_login_at: string | null;
}
