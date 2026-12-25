import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { cryptoRandomId, getDb, writeAuditLog } from '../db/sqlite.ts';
import { requireAuth, type AuthedRequest } from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { validateTargetUrl } from '../security/ssrf.ts';
import { verifyDomainOwnership } from '../verification/domainVerifier.ts';

export const domainRouter = Router();

const verifyLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 15,
  keyPrefix: 'domain_verify',
  message: 'Too many verification attempts. Please wait a minute.',
});

const challengeSchema = z.object({
  url: z.string().min(3).max(500),
});

const verifySchema = z.object({
  url: z.string().min(3).max(500).optional(),
  domainId: z.string().optional(),
  method: z.enum(['DNS_TXT', 'FILE']),
});

function serializeDomain(row: Record<string, unknown>) {
  const hostname = String(row.hostname);
  const token = String(row.verification_token);
  return {
    id: String(row.id),
    hostname,
    canonicalUrl: String(row.canonical_url),
    status: String(row.status),
    verificationMethod: row.verification_method ? String(row.verification_method) : null,
    verificationToken: token,
    verificationError: row.verification_error ? String(row.verification_error) : null,
    verifiedAt: row.verified_at ? String(row.verified_at) : null,
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    instructions: {
      dnsTxt: {
        type: 'TXT',
        host: `_nuble-verify.${hostname}`,
        alternateHost: hostname,
        value: `nuble-verify=${token}`,
      },
      file: {
        url: `https://${hostname}/.well-known/nuble-verification.txt`,
        path: '/.well-known/nuble-verification.txt',
        content: `nuble-verify=${token}`,
      },
    },
  };
}

domainRouter.get('/', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const rows = db
    .prepare(`SELECT * FROM domains WHERE user_id = ? ORDER BY updated_at DESC`)
    .all(req.user!.id);
  res.json({ domains: rows.map(serializeDomain) });
});

// Create or retrieve domain verification challenge token
domainRouter.post('/challenge', requireAuth, verifyLimiter, (req: AuthedRequest, res) => {
  const parsed = challengeSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please enter a valid website URL.' });
    return;
  }

  const check = validateTargetUrl(parsed.data.url);
  if (!check.valid || !check.hostname || !check.normalizedUrl) {
    res.status(400).json({ error: check.error || 'URL rejected by security policy.' });
    return;
  }

  const db = getDb();
  const existing = db
    .prepare(`SELECT * FROM domains WHERE user_id = ? AND hostname = ?`)
    .get(req.user!.id, check.hostname) as Record<string, unknown> | undefined;

  if (existing) {
    res.json({ domain: serializeDomain(existing) });
    return;
  }

  const id = cryptoRandomId('dom');
  const token = crypto.randomBytes(18).toString('base64url');
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO domains (id, user_id, hostname, canonical_url, status, verification_method, verification_token, verification_error, verified_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, 'PENDING', NULL, ?, NULL, NULL, ?, ?)`
  ).run(id, req.user!.id, check.hostname, check.normalizedUrl, token, now, now);

  writeAuditLog({
    userId: req.user!.id,
    action: 'DOMAIN_CHALLENGE_CREATED',
    resourceType: 'DOMAIN',
    resourceId: id,
    ipAddress: req.ip || null,
    details: { hostname: check.hostname },
  });

  const created = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(id)!;
  res.status(201).json({ domain: serializeDomain(created) });
});

// POST /api/domains/verify — performs REAL DNS TXT or /.well-known verification file check
domainRouter.post('/verify', requireAuth, verifyLimiter, async (req: AuthedRequest, res) => {
  const parsed = verifySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Specify a valid domain and verification method (DNS_TXT or FILE).' });
    return;
  }

  const db = getDb();
  let row: Record<string, unknown> | undefined;

  if (parsed.data.domainId) {
    row = db
      .prepare(`SELECT * FROM domains WHERE id = ? AND user_id = ?`)
      .get(parsed.data.domainId, req.user!.id);
  } else if (parsed.data.url) {
    const check = validateTargetUrl(parsed.data.url);
    if (!check.valid || !check.hostname || !check.normalizedUrl) {
      res.status(400).json({ error: check.error || 'URL rejected by security policy.' });
      return;
    }
    row = db
      .prepare(`SELECT * FROM domains WHERE user_id = ? AND hostname = ?`)
      .get(req.user!.id, check.hostname);
    if (!row) {
      const id = cryptoRandomId('dom');
      const token = crypto.randomBytes(18).toString('base64url');
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO domains (id, user_id, hostname, canonical_url, status, verification_token, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?)`
      ).run(id, req.user!.id, check.hostname, check.normalizedUrl, token, now, now);
      row = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(id);
    }
  }

  if (!row) {
    res.status(404).json({ error: 'Domain not found. Create a verification challenge first.' });
    return;
  }

  const domainId = String(row.id);
  const hostname = String(row.hostname);
  const token = String(row.verification_token);

  const verification = await verifyDomainOwnership({
    hostname,
    token,
    method: parsed.data.method,
  });

  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO domain_verifications (id, domain_id, method, attempted_target, result, details, attempted_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    cryptoRandomId('ver'),
    domainId,
    parsed.data.method,
    verification.attemptedTarget,
    verification.verified ? 'VERIFIED' : 'FAILED',
    verification.details,
    now
  );

  if (verification.verified) {
    db.prepare(
      `UPDATE domains SET status = 'VERIFIED', verification_method = ?, verification_error = NULL, verified_at = ?, updated_at = ? WHERE id = ?`
    ).run(parsed.data.method, now, now, domainId);
  } else {
    db.prepare(
      `UPDATE domains SET status = 'FAILED', verification_method = ?, verification_error = ?, updated_at = ? WHERE id = ?`
    ).run(parsed.data.method, verification.details, now, domainId);
  }

  writeAuditLog({
    userId: req.user!.id,
    action: verification.verified ? 'DOMAIN_VERIFIED' : 'DOMAIN_VERIFICATION_FAILED',
    resourceType: 'DOMAIN',
    resourceId: domainId,
    ipAddress: req.ip || null,
    details: { hostname, method: parsed.data.method, details: verification.details },
  });

  const updated = db.prepare(`SELECT * FROM domains WHERE id = ?`).get(domainId)!;
  res.json({
    verified: verification.verified,
    message: verification.details,
    domain: serializeDomain(updated),
  });
});

domainRouter.delete('/:id', requireAuth, (req: AuthedRequest, res) => {
  const db = getDb();
  const row = db
    .prepare(`SELECT id, hostname FROM domains WHERE id = ? AND user_id = ?`)
    .get(req.params.id, req.user!.id) as { id: string; hostname: string } | undefined;

  if (!row) {
    res.status(404).json({ error: 'Domain not found.' });
    return;
  }

  db.prepare(`DELETE FROM domains WHERE id = ? AND user_id = ?`).run(row.id, req.user!.id);
  writeAuditLog({
    userId: req.user!.id,
    action: 'DOMAIN_DELETED',
    resourceType: 'DOMAIN',
    resourceId: row.id,
    ipAddress: req.ip || null,
    details: { hostname: row.hostname },
  });

  res.json({ ok: true });
});
