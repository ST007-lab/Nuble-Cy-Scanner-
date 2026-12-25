import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { config } from './server/config.ts';
import { getDb } from './server/db/sqlite.ts';
import { authRouter } from './server/routes/authRoutes.ts';
import { abuseRouter, adminRouter, dashboardRouter } from './server/routes/dashboardRoutes.ts';
import { domainRouter } from './server/routes/domainRoutes.ts';
import { scanRouter } from './server/routes/scanRoutes.ts';
import { ensureEnvAdminIfConfigured } from './server/security/auth.ts';

async function bootstrap() {
  // Initialize SQLite database & optional env-configured admin
  getDb();
  ensureEnvAdminIfConfigured();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers (preserve iframe embedding inside AI Studio preview)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // Explicit CORS allowlist for separately deployed frontends (no wildcard on authenticated routes)
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && config.corsOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  app.use(express.json({ limit: '256kb' }));

  // Health check
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'nuble-cy-scanner', timestamp: new Date().toISOString() });
  });

  // REST API routes
  app.use('/api/auth', authRouter);
  app.use('/api/domains', domainRouter);
  app.use('/api/scans', scanRouter);
  app.use('/api/dashboard', dashboardRouter);
  app.use('/api/admin', adminRouter);
  app.use('/api/abuse-reports', abuseRouter);

  // Unmatched API 404
  app.use('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Sanitized error handler
  app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    if ((err as { type?: string }).type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  // Frontend serving: Vite middlewares in development, static dist/ in production
  if (!config.isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(config.port, '0.0.0.0', () => {
    console.log(`NUBLE CY-SCANNER server running on http://localhost:${config.port}`);
  });
}

bootstrap().catch((err) => {
  console.error('Failed to start NUBLE CY-SCANNER server:', err);
  process.exit(1);
});
