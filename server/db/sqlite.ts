import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { config } from '../config.ts';

let dbInstance: DatabaseSync | null = null;

export function getDb(): DatabaseSync {
  if (dbInstance) return dbInstance;
  const dir = path.dirname(config.sqlitePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const db = new DatabaseSync(config.sqlitePath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');
  initSchema(db);
  dbInstance = db;
  return db;
}

export function initSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      full_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('USER', 'ADMIN')) DEFAULT 'USER',
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS domains (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      canonical_url TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING', 'VERIFIED', 'FAILED', 'REVOKED')) DEFAULT 'PENDING',
      verification_method TEXT CHECK (verification_method IN ('DNS_TXT', 'FILE') OR verification_method IS NULL),
      verification_token TEXT NOT NULL,
      verification_error TEXT,
      verified_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE(user_id, hostname),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_domains_user ON domains(user_id);

    CREATE TABLE IF NOT EXISTS domain_verifications (
      id TEXT PRIMARY KEY,
      domain_id TEXT NOT NULL,
      method TEXT NOT NULL CHECK (method IN ('DNS_TXT', 'FILE')),
      attempted_target TEXT NOT NULL,
      result TEXT NOT NULL CHECK (result IN ('VERIFIED', 'FAILED')),
      details TEXT,
      attempted_at TEXT NOT NULL,
      FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS scan_jobs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      domain_id TEXT NOT NULL,
      target_url TEXT NOT NULL,
      hostname TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'COMPLETED_PARTIAL', 'FAILED', 'CANCELLED')) DEFAULT 'QUEUED',
      current_stage TEXT NOT NULL DEFAULT 'URL_VALIDATION',
      stages_json TEXT NOT NULL,
      security_score INTEGER,
      score_breakdown_json TEXT,
      coverage_percent REAL,
      findings_summary_json TEXT,
      ai_status TEXT NOT NULL DEFAULT 'PENDING',
      ai_notice TEXT,
      error_message TEXT,
      dkim_selector TEXT,
      started_at TEXT,
      completed_at TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs(user_id);
    CREATE INDEX IF NOT EXISTS idx_scan_jobs_domain ON scan_jobs(domain_id);

    CREATE TABLE IF NOT EXISTS scan_results (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      module_name TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'WARNING', 'NOT_TESTED', 'ERROR')),
      duration_ms INTEGER NOT NULL,
      checks_run INTEGER NOT NULL,
      summary TEXT NOT NULL,
      raw_metadata_json TEXT,
      executed_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id);

    CREATE TABLE IF NOT EXISTS security_findings (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      domain_id TEXT NOT NULL,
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
      evidence_json TEXT NOT NULL,
      affected_url TEXT NOT NULL,
      remediation_summary TEXT NOT NULL,
      ai_explanation_json TEXT,
      detected_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scan_jobs(id) ON DELETE CASCADE,
      FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_findings_scan ON security_findings(scan_id);
    CREATE INDEX IF NOT EXISTS idx_findings_domain_fp ON security_findings(domain_id, fingerprint);

    CREATE TABLE IF NOT EXISTS finding_history (
      id TEXT PRIMARY KEY,
      finding_id TEXT NOT NULL,
      changed_by TEXT,
      previous_state TEXT,
      new_state TEXT NOT NULL,
      note TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (finding_id) REFERENCES security_findings(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS pdf_reports (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      filename TEXT NOT NULL,
      byte_size INTEGER NOT NULL,
      generated_at TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scan_jobs(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL,
      resource_id TEXT,
      ip_address TEXT,
      details_json TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);

    CREATE TABLE IF NOT EXISTS abuse_reports (
      id TEXT PRIMARY KEY,
      reporter_email TEXT,
      target_domain TEXT NOT NULL,
      description TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('OPEN', 'REVIEWING', 'RESOLVED', 'DISMISSED')) DEFAULT 'OPEN',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS api_usage_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      service TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      status_code INTEGER,
      duration_ms INTEGER,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS system_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);
}

export function writeAuditLog(params: {
  userId?: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  ipAddress?: string | null;
  details?: Record<string, unknown>;
}): void {
  try {
    const db = getDb();
    db.prepare(
      `INSERT INTO audit_logs (id, user_id, action, resource_type, resource_id, ip_address, details_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      cryptoRandomId('aud'),
      params.userId ?? null,
      params.action,
      params.resourceType,
      params.resourceId ?? null,
      params.ipAddress ?? null,
      JSON.stringify(params.details ?? {}),
      new Date().toISOString()
    );
  } catch {
    // Do not break request flow if audit logging hits transient error
  }
}

export function logApiUsage(params: {
  userId?: string | null;
  service: string;
  endpoint: string;
  statusCode?: number;
  durationMs?: number;
}): void {
  try {
    const db = getDb();
    db.prepare(
      `INSERT INTO api_usage_logs (id, user_id, service, endpoint, status_code, duration_ms, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(
      cryptoRandomId('api'),
      params.userId ?? null,
      params.service,
      params.endpoint,
      params.statusCode ?? null,
      params.durationMs ?? null,
      new Date().toISOString()
    );
  } catch {
    // Ignore telemetry error
  }
}

import crypto from 'node:crypto';
export function cryptoRandomId(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(10).toString('hex')}`;
}
