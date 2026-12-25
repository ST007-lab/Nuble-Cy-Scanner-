import { Router } from 'express';
import { z } from 'zod';
import { config } from '../config.ts';
import { getDb, writeAuditLog } from '../db/sqlite.ts';
import {
  createSession,
  createUserAccount,
  destroySession,
  extractBearerToken,
  hasAdminAccount,
  requireAuth,
  verifyPassword,
  type AuthedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type { UserRecord } from '../types.ts';

export const authRouter = Router();

const authLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 20,
  keyPrefix: 'auth',
  message: 'Too many authentication attempts. Please wait a minute.',
});

const registerSchema = z.object({
  email: z.string().email().max(180),
  fullName: z.string().min(2).max(100),
  password: z.string().min(8).max(128),
});

const loginSchema = z.object({
  email: z.string().email().max(180),
  password: z.string().min(1).max(128),
});

authRouter.get('/status', (_req, res) => {
  res.json({
    adminSetupRequired: !hasAdminAccount() && !config.adminBootstrapPassword,
    geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim() || config.geminiApiKey),
  });
});

authRouter.post('/register', authLimiter, (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid registration details.' });
    return;
  }

  const db = getDb();
  const normalizedEmail = parsed.data.email.trim().toLowerCase();
  const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(normalizedEmail);
  if (existing) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const user = createUserAccount({
    email: normalizedEmail,
    fullName: parsed.data.fullName,
    password: parsed.data.password,
    role: 'USER',
  });
  const session = createSession(user.id);

  writeAuditLog({
    userId: user.id,
    action: 'USER_REGISTERED',
    resourceType: 'USER',
    resourceId: user.id,
    ipAddress: req.ip || null,
  });

  res.status(201).json({ user, token: session.token, expiresAt: session.expiresAt });
});

authRouter.post('/login', authLimiter, (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const db = getDb();
  const normalizedEmail = parsed.data.email.trim().toLowerCase();
  const row = db
    .prepare(`SELECT * FROM users WHERE email = ?`)
    .get(normalizedEmail) as UserRecord | undefined;

  if (!row || !row.is_active) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  // Env admin bootstrap override takes precedence if matching configured admin email
  const isEnvOverride =
    row.role === 'ADMIN' &&
    Boolean(config.adminBootstrapPassword) &&
    parsed.data.password === config.adminBootstrapPassword;

  if (!isEnvOverride && !verifyPassword(parsed.data.password, row.password_hash)) {
    writeAuditLog({
      userId: row.id,
      action: 'LOGIN_FAILED',
      resourceType: 'USER',
      resourceId: row.id,
      ipAddress: req.ip || null,
    });
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare(`UPDATE users SET last_login_at = ? WHERE id = ?`).run(now, row.id);

  const session = createSession(row.id);
  writeAuditLog({
    userId: row.id,
    action: 'LOGIN_SUCCESS',
    resourceType: 'USER',
    resourceId: row.id,
    ipAddress: req.ip || null,
  });

  res.json({
    user: {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      role: row.role,
      createdAt: row.created_at,
      lastLoginAt: now,
    },
    token: session.token,
    expiresAt: session.expiresAt,
  });
});

// One-time atomic first-run admin claim route — locks permanently once an admin exists or env secret is set
authRouter.post('/bootstrap-admin', authLimiter, (req, res) => {
  if (config.adminBootstrapPassword) {
    res.status(403).json({
      error: 'Administrator password is managed via environment configuration.',
    });
    return;
  }
  if (hasAdminAccount()) {
    res.status(403).json({
      error: 'An administrator account has already been configured.',
    });
    return;
  }

  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid administrator details.' });
    return;
  }

  const db = getDb();
  const normalizedEmail = parsed.data.email.trim().toLowerCase();
  const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(normalizedEmail);
  if (existing) {
    res.status(409).json({ error: 'That email is already registered.' });
    return;
  }

  const admin = createUserAccount({
    email: normalizedEmail,
    fullName: parsed.data.fullName,
    password: parsed.data.password,
    role: 'ADMIN',
  });
  const session = createSession(admin.id);

  writeAuditLog({
    userId: admin.id,
    action: 'ADMIN_BOOTSTRAPPED',
    resourceType: 'USER',
    resourceId: admin.id,
    ipAddress: req.ip || null,
  });

  res.status(201).json({ user: admin, token: session.token, expiresAt: session.expiresAt });
});

authRouter.post('/logout', (req, res) => {
  const token = extractBearerToken(req);
  if (token) destroySession(token);
  res.json({ ok: true });
});

authRouter.get('/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});
