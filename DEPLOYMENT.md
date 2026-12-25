# NUBLE CY-SCANNER — Installation & Deployment Guide

A product by **NUBLIX TECH** · *"Your Website. Our Watch."*

## 1. Architecture Summary

- **Frontend (`/src`)**: React 19 + TypeScript + Tailwind CSS v4 + Recharts + Lucide icons. Communicates with the backend exclusively via `/api/*` REST routes using an in-memory Bearer session token.
- **Backend (`/server`, `/server.ts`)**: Node.js 22+ Express REST API with background scan job orchestrator, strict SSRF/DNS-rebinding IP pinning, rate limiting, audit logging, and server-side PDF report generation (`pdfkit`).
- **Database**:
  - **Local / MVP**: Built-in `node:sqlite` (`DatabaseSync`) storing data at `SQLITE_PATH` (`./data/nuble-cy-scanner.sqlite`). Zero native compilation required.
  - **Production PostgreSQL**: Complete DDL schema provided in `/database/schema.postgres.sql`.
- **Engine 1 (Deterministic Scanner)**: 9 independent modules (`HTTPS_TLS`, `SECURITY_HEADERS`, `DNS_SECURITY`, `HTTP_CONFIG`, `COOKIE_SECURITY`, `PUBLIC_EXPOSURE`, `VULNERABILITY_INTEL`, `MIXED_CONTENT`, `ADDITIONAL_CONFIG`).
- **Engine 2 (Gemini AI Explanations)**: Server-side `@google/genai` Interactions API (`gemini-helium`) explaining structured scanner output with strict anti-hallucination guardrails. Gracefully falls back with an AI-unavailable notice if `GEMINI_API_KEY` is omitted.

## 2. Local Installation

```bash
npm install
cp .env.example .env
# Set GEMINI_API_KEY (optional) and ADMIN_BOOTSTRAP_PASSWORD (optional)
npm run dev
```

Open `http://localhost:3000`. If `ADMIN_BOOTSTRAP_PASSWORD` is unset on first run, click **Sign In → Admin Setup** to claim the initial administrator account once (the route locks permanently after creation).

## 3. Running Automated Tests

```bash
npm test
```

Tests run against a controlled local fixture server (`127.0.0.1` loopback test flag strictly internal to `tests/scanner.test.ts` and never exposed over HTTP) covering URL validation, private IP blocking, redirect scope enforcement, request timeouts, scanner modules, scoring coverage math, Gemini fallback, PDF generation, and authentication/session handling.

## 4. Production Build & Separate Deployment

### Single-Service Deployment
```bash
npm run build
NODE_ENV=production PORT=3000 npm start
```

### Separately Deployable Frontend & Backend
1. **Frontend**: Build `dist/` with `npx vite build` and deploy to any static host (Cloudflare Pages, Vercel, Netlify, S3/CloudFront). Proxy `/api/*` requests to your backend origin or set `CORS_ORIGIN` on the backend to your exact frontend domain.
2. **Backend**: Build `dist/server.js` with `npx esbuild server.ts --bundle --platform=node --format=esm --packages=external --outfile=dist/server.js` and run `node dist/server.js` on a Node.js 22+ host (Cloud Run, Fly.io, Railway, Render, or a hardened Linux VM).
3. **PostgreSQL Migration**: Provision PostgreSQL and execute `database/schema.postgres.sql`. Update `DATABASE_URL` in your production secrets manager and wire a `pg` repository adapter implementing the same parameterized queries used in `server/db/sqlite.ts`.

## 5. Honest Infrastructure & API Cost Notes (MVP)

- **Hosting**: Small Node.js container (Cloud Run / Fly.io / Railway) typically costs $0–$7/month on low traffic free/starter tiers.
- **Database**: SQLite on a persistent disk costs $0 extra for single-instance MVPs. Managed PostgreSQL (Neon, Supabase, Cloud SQL) typically starts at $0 (free tier) to ~$10–$15/month for production HA/backups.
- **Gemini API**: Metered per input/output token when `GEMINI_API_KEY` is active. Using `gemini-helium` with `thinking_level: "low"` and sending only actionable findings minimizes token costs.
- **NIST NVD API 2.0**: Free public API (rate-limited without a key; optional free `NVD_API_KEY` raises limits).
- **PDF Generation & DNS/TLS/HTTP Checks**: Run natively on your backend server with zero third-party SaaS cost.
