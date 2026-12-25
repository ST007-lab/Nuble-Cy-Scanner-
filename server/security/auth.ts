import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { config } from '../config.ts';
import { cryptoRandomId, getDb } from '../db/sqlite.ts';
import type { UserRecord, UserRole } from '../types.ts';

export interface AuthenticatedUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface AuthedRequest extends Request {
  user?: AuthenticatedUser;
  sessionToken?: string;
}

const SCRYPT_KEYLEN = 64;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function hashSessionToken(token: string): string {
  return crypto
    .createHmac('sha256', config.sessionSecret)
    .update(token)
    .digest('hex');
}

export function createSession(userId: string): { token: string; expiresAt: string } {
  const db = getDb();
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashSessionToken(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + config.sessionTtlMs).toISOString();

  db.prepare(
    `INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`
  ).run(tokenHash, userId, now.toISOString(), expiresAt);

  // Prune expired sessions lazily
  db.prepare(`DELETE FROM sessions WHERE expires_at < ?`).run(now.toISOString());

  return { token, expiresAt };
}

export function destroySession(token: string): void {
  const db = getDb();
  const tokenHash = hashSessionToken(token);
  db.prepare(`DELETE FROM sessions WHERE token_hash = ?`).run(tokenHash);
}

export function getUserByToken(token: string): AuthenticatedUser | null {
  if (!token || token.length < 16) return null;
  const db = getDb();
  const tokenHash = hashSessionToken(token);
  const now = new Date().toISOString();

  const row = db
    .prepare(
      `SELECT u.id, u.email, u.full_name, u.role, u.is_active, u.created_at, u.last_login_at, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ?`
    )
    .get(tokenHash, now) as (UserRecord & { expires_at: string }) | undefined;

  if (!row || !row.is_active) return null;

  return {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    createdAt: row.created_at,
    lastLoginAt: row.last_login_at,
  };
}

export function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  return null;
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const user = getUserByToken(token);
  if (!user) {
    res.status(401).json({ error: 'Session invalid or expired. Please sign in again.' });
    return;
  }
  req.user = user;
  req.sessionToken = token;
  next();
}

export function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (!req.user || req.user.role !== 'ADMIN') {
      res.status(403).json({ error: 'Administrator privileges are required to access this resource.' });
      return;
    }
    next();
  });
}

export function hasAdminAccount(): boolean {
  const db = getDb();
  const row = db
    .prepare(`SELECT COUNT(*) as cnt FROM users WHERE role = 'ADMIN'`)
    .get() as { cnt: number } | undefined;
  return Number(row?.cnt || 0) > 0;
}

export function createUserAccount(params: {
  email: string;
  fullName: string;
  password: string;
  role?: UserRole;
}): AuthenticatedUser {
  const db = getDb();
  const id = cryptoRandomId('usr');
  const now = new Date().toISOString();
  const normalizedEmail = params.email.trim().toLowerCase();
  const role: UserRole = params.role === 'ADMIN' ? 'ADMIN' : 'USER';
  const passwordHash = hashPassword(params.password);

  db.prepare(
    `INSERT INTO users (id, email, full_name, password_hash, role, is_active, created_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, 1, ?, ?)`
  ).run(id, normalizedEmail, params.fullName.trim(), passwordHash, role, now, now);

  return {
    id,
    email: normalizedEmail,
    fullName: params.fullName.trim(),
    role,
    createdAt: now,
    lastLoginAt: now,
  };
}

/**
 * If ADMIN_BOOTSTRAP_PASSWORD is configured via environment variables, ensures an admin account
 * exists without ever inventing unreachable random passwords.
 */
export function ensureEnvAdminIfConfigured(): void {
  if (!config.adminBootstrapPassword) return;
  const db = getDb();
  const existing = db
    .prepare(`SELECT id FROM users WHERE role = 'ADMIN' LIMIT 1`)
    .get() as { id: string } | undefined;
  if (existing) {
    // Environment override always takes precedence over previously stored admin password
    return;
  }
  const email = 'admin@nublixtech.local';
  const byEmail = db.prepare(`SELECT id FROM users WHERE email = ?`).get(email) as { id: string } | undefined;
  if (!byEmail) {
    createUserAccount({
      email,
      fullName: 'Platform Administrator',
      password: config.adminBootstrapPassword,
      role: 'ADMIN',
    });
  }
}
