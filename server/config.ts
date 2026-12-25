import crypto from 'node:crypto';
import path from 'node:path';

export const config = {
  port: Number(process.env.PORT || 3000),
  nodeEnv: process.env.NODE_ENV || 'development',
  isProduction: process.env.NODE_ENV === 'production',
  appUrl: process.env.APP_URL || 'http://localhost:3000',
  sqlitePath: path.resolve(process.env.SQLITE_PATH || './data/nuble-cy-scanner.sqlite'),
  sessionSecret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  sessionTtlMs: 24 * 60 * 60 * 1000, // 24 hours
  adminBootstrapPassword: (process.env.ADMIN_BOOTSTRAP_PASSWORD || '').trim(),
  geminiApiKey: (process.env.GEMINI_API_KEY || '').trim(),
  nvdApiKey: (process.env.NVD_API_KEY || '').trim(),
  corsOrigins: (process.env.CORS_ORIGIN || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  scanner: {
    requestTimeoutMs: 7000,
    tlsTimeoutMs: 7000,
    dnsTimeoutMs: 5000,
    maxRedirects: 5,
    maxResponseBytes: 512 * 1024, // 512 KB cap per response
    userAgent: 'NUBLE-CY-SCANNER/1.0 (+https://nublixtech.security/scanner)',
  },
};
