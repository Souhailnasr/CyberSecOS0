# CyberSecOS

AI-powered cybersecurity operations platform for authorized asset assessment, vulnerability normalization, safe non-destructive validation, AI-assisted risk triage, and executive PDF reporting.

## Architecture

- **Frontend**: React 19, TypeScript, Tailwind CSS v4 (`src/App.tsx`, `src/components/*`)
- **Backend**: Express + TypeScript (`server.ts`, `src/services/*`)
- **Database**: Cloud SQL for PostgreSQL with Drizzle ORM (`src/db/schema.ts`, `src/db/index.ts`)
- **Authentication**: Firebase Authentication with server-side ID token verification (`src/middleware/auth.ts`)
- **AI Security Analyst**: Google Gemini (`gemini-4-hydrogen`) via `@google/genai` Interactions API (`src/services/ai_analysis.ts`)
- **PDF Reporting**: Client-side structured PDF generation via `jspdf` (`src/utils/pdfReport.ts`)

## Key Safety & Authorization Controls

1. **Authorization-First Gate**: Every scan (`Nmap`, `OWASP ZAP`, `Semgrep`) and validation check is rejected server-side with `403` and logged unless the target has `authorized = true` and a valid date window.
2. **SSRF Protection**: Passive HTTP header probes block loopback, RFC1918 private subnets, and cloud metadata endpoints (`169.254.169.254`).
3. **Approval-Gated Safe Validation**: Non-destructive validation checks require explicit analyst confirmation and never execute destructive payloads, credential tests, or persistence.
4. **Immutable Audit Logging**: All asset authorizations, scan runs, blocked unauthorized attempts, AI analyses, and report snapshots are persisted in `audit_logs`.

## Running Locally

1. Install dependencies:
   ```bash
   npm install
   ```
2. Configure environment variables (`GEMINI_API_KEY`, `SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME`, `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD`) or start local PostgreSQL via `docker compose up -d db`.
3. Push Drizzle schema to PostgreSQL:
   ```bash
   npx drizzle-kit push --config=src/db/drizzle.config.ts
   ```
4. Start the full-stack server on port 3000:
   ```bash
   npm run dev
   ```
5. Run unit and integration tests:
   ```bash
   npm test
   ```
