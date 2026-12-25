-- NUBLE CY-SCANNER Production PostgreSQL Schema
-- Product by NUBLIX TECH — "Your Website. Our Watch."

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('USER', 'ADMIN')) DEFAULT 'USER',
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS domains (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  hostname TEXT NOT NULL,
  canonical_url TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'VERIFIED', 'FAILED', 'REVOKED')) DEFAULT 'PENDING',
  verification_method TEXT CHECK (verification_method IN ('DNS_TXT', 'FILE')),
  verification_token TEXT NOT NULL,
  verification_error TEXT,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(user_id, hostname)
);
CREATE INDEX IF NOT EXISTS idx_domains_user ON domains(user_id);

CREATE TABLE IF NOT EXISTS domain_verifications (
  id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  method TEXT NOT NULL CHECK (method IN ('DNS_TXT', 'FILE')),
  attempted_target TEXT NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('VERIFIED', 'FAILED')),
  details TEXT,
  attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_jobs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  target_url TEXT NOT NULL,
  hostname TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'COMPLETED_PARTIAL', 'FAILED', 'CANCELLED')) DEFAULT 'QUEUED',
  current_stage TEXT NOT NULL DEFAULT 'URL_VALIDATION',
  stages_json JSONB NOT NULL,
  security_score INTEGER,
  score_breakdown_json JSONB,
  coverage_percent DOUBLE PRECISION,
  findings_summary_json JSONB,
  ai_status TEXT NOT NULL DEFAULT 'PENDING',
  ai_notice TEXT,
  error_message TEXT,
  dkim_selector TEXT,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_domain ON scan_jobs(domain_id);

CREATE TABLE IF NOT EXISTS scan_results (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  module_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'WARNING', 'NOT_TESTED', 'ERROR')),
  duration_ms INTEGER NOT NULL,
  checks_run INTEGER NOT NULL,
  summary TEXT NOT NULL,
  raw_metadata_json JSONB,
  executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id);

CREATE TABLE IF NOT EXISTS security_findings (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  check_id TEXT NOT NULL,
  module TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'WARNING', 'NOT_TESTED', 'ERROR')),
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
  confidence TEXT NOT NULL CHECK (confidence IN ('HIGH', 'MEDIUM', 'LOW')),
  workflow_state TEXT NOT NULL CHECK (workflow_state IN (
    'OPEN',
    'ACKNOWLEDGED',
    'RESOLVED_AWAITING_VERIFICATION',
    'REOPENED',
    'NEEDS_MANUAL_REVIEW',
    'RESOLVED_VERIFIED'
  )) DEFAULT 'OPEN',
  technical_description TEXT NOT NULL,
  evidence_json JSONB NOT NULL,
  affected_url TEXT NOT NULL,
  remediation_summary TEXT NOT NULL,
  ai_explanation_json JSONB,
  detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON security_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_domain_fp ON security_findings(domain_id, fingerprint);

CREATE TABLE IF NOT EXISTS finding_history (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL REFERENCES security_findings(id) ON DELETE CASCADE,
  changed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  previous_state TEXT,
  new_state TEXT NOT NULL,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pdf_reports (
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  filename TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  generated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  ip_address TEXT,
  details_json JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS abuse_reports (
  id TEXT PRIMARY KEY,
  reporter_email TEXT,
  target_domain TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'REVIEWING', 'RESOLVED', 'DISMISSED')) DEFAULT 'OPEN',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_usage_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  service TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  status_code INTEGER,
  duration_ms INTEGER,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
