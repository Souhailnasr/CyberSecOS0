import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { and, eq } from 'drizzle-orm';
import { db } from './src/db/index.ts';
import { assets, auditLogs, scans, users, vulnerabilities } from './src/db/schema.ts';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  createAsset,
  deleteAsset,
  listAssets,
  updateAssetAuthorization,
} from './src/services/assets.ts';
import { listAuditLogs, recordAuditLog } from './src/services/audit.ts';
import { analyzeFindingWithGemini, askSecurityCopilot } from './src/services/ai_analysis.ts';
import { seedDemoWorkspaceForUser } from './src/services/demo_seed.ts';
import {
  calculateSecurityScore,
  createSecurityReport,
  listReports,
} from './src/services/reporting.ts';
import {
  AuthorizationRequiredError,
  executeAuthorizedScan,
  listScans,
  type ScannerEngine,
} from './src/services/scanning.ts';
import {
  executeSafeValidation,
  listVulnerabilities,
  updateVulnerabilityStatus,
} from './src/services/vulnerabilities.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function createApp() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'CyberSecOS' });
  });

  // Current user profile & role management
  app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
    res.json({ user: req.dbUser });
  });

  app.patch('/api/me/role', requireAuth, async (req: AuthRequest, res) => {
    try {
      const dbUser = req.dbUser!;
      const role = req.body?.role;
      const allowedRoles = ['admin', 'lead_analyst', 'analyst', 'auditor'];
      if (!allowedRoles.includes(role)) {
        res.status(400).json({ error: 'Invalid role selection.' });
        return;
      }

      const [updated] = await db
        .update(users)
        .set({ role })
        .where(eq(users.id, dbUser.id))
        .returning({
          id: users.id,
          uid: users.uid,
          email: users.email,
          displayName: users.displayName,
          role: users.role,
        });

      await recordAuditLog({
        userId: dbUser.id,
        actorEmail: dbUser.email,
        action: 'USER_ROLE_UPDATED',
        targetResource: dbUser.email,
        details: `Updated operator role to "${role}".`,
        outcome: 'allowed',
      });

      res.json({ user: updated });
    } catch (error) {
      console.error('Failed to update role:', error);
      res.status(500).json({ error: 'Failed to update operator role.' });
    }
  });

  // Overview workspace bootstrap (auto-seeds clearly marked [Demo] data on very first login)
  app.get('/api/overview', requireAuth, async (req: AuthRequest, res) => {
    try {
      const dbUser = req.dbUser!;
      const existingLogs = await listAuditLogs(dbUser.id, 1);
      if (existingLogs.length === 0) {
        await seedDemoWorkspaceForUser(dbUser.id, dbUser.email);
      }

      const [assetRows, scanRows, vulnRows, reportRows, auditRows] = await Promise.all([
        listAssets(dbUser.id),
        listScans(dbUser.id),
        listVulnerabilities(dbUser.id),
        listReports(dbUser.id),
        listAuditLogs(dbUser.id, 80),
      ]);

      const securityScore = calculateSecurityScore(vulnRows);

      res.json({
        user: dbUser,
        securityScore,
        assets: assetRows,
        scans: scanRows,
        vulnerabilities: vulnRows,
        reports: reportRows,
        auditLogs: auditRows,
      });
    } catch (error) {
      console.error('Overview load failed:', error);
      res.status(500).json({ error: 'Failed to load CyberSecOS workspace data.' });
    }
  });

  app.post('/api/demo/seed', requireAuth, async (req: AuthRequest, res) => {
    try {
      const dbUser = req.dbUser!;
      const result = await seedDemoWorkspaceForUser(dbUser.id, dbUser.email);
      res.json(result);
    } catch (error) {
      console.error('Demo seed failed:', error);
      res.status(500).json({ error: 'Failed to seed demo workspace.' });
    }
  });

  app.delete('/api/demo', requireAuth, async (req: AuthRequest, res) => {
    try {
      const dbUser = req.dbUser!;
      await db
        .delete(vulnerabilities)
        .where(and(eq(vulnerabilities.userId, dbUser.id), eq(vulnerabilities.isDemo, true)));
      await db.delete(scans).where(and(eq(scans.userId, dbUser.id), eq(scans.isDemo, true)));
      await db.delete(assets).where(and(eq(assets.userId, dbUser.id), eq(assets.isDemo, true)));

      await recordAuditLog({
        userId: dbUser.id,
        actorEmail: dbUser.email,
        action: 'DEMO_DATA_CLEARED',
        targetResource: 'CyberSecOS Demo Environment',
        details: 'Removed all [Demo] assets, scans, and findings from workspace.',
        outcome: 'allowed',
      });

      res.json({ cleared: true });
    } catch (error) {
      console.error('Clear demo data failed:', error);
      res.status(500).json({ error: 'Failed to clear demo data.' });
    }
  });

  // Assets & Authorization Registry
  app.get('/api/assets', requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listAssets(req.dbUser!.id);
      res.json({ assets: rows });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load assets.' });
    }
  });

  app.post('/api/assets', requireAuth, async (req: AuthRequest, res) => {
    try {
      const dbUser = req.dbUser!;
      const body = req.body ?? {};
      if (!body.name || !body.targetValue || !body.authorizationRef || !body.authorizedBy) {
        res.status(400).json({
          error: 'Name, target value, authorization reference, and authorizer are required.',
        });
        return;
      }

      const asset = await createAsset(dbUser.id, dbUser.email, {
        name: String(body.name),
        assetType: body.assetType ?? 'application',
        targetValue: String(body.targetValue),
        environment: body.environment ?? 'staging',
        criticality: body.criticality ?? 'high',
        authorized: Boolean(body.authorized),
        authorizationRef: String(body.authorizationRef),
        authorizedBy: String(body.authorizedBy),
        validFrom: String(body.validFrom || new Date().toISOString().slice(0, 10)),
        validUntil: String(
          body.validUntil || new Date(Date.now() + 90 * 86400 * 1000).toISOString().slice(0, 10),
        ),
        scopeInclude: String(body.scopeInclude || 'Standard non-destructive posture checks'),
        scopeExclude: String(body.scopeExclude || 'DoS, credential brute force, destructive payloads'),
      });

      res.status(201).json({ asset });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to create asset.' });
    }
  });

  app.patch('/api/assets/:id/authorization', requireAuth, async (req: AuthRequest, res) => {
    try {
      const assetId = Number(req.params.id);
      if (!Number.isInteger(assetId)) {
        res.status(400).json({ error: 'Invalid asset ID.' });
        return;
      }
      const updated = await updateAssetAuthorization(
        req.dbUser!.id,
        req.dbUser!.email,
        assetId,
        req.body ?? {},
      );
      if (!updated) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      res.json({ asset: updated });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update authorization.' });
    }
  });

  app.delete('/api/assets/:id', requireAuth, async (req: AuthRequest, res) => {
    try {
      const assetId = Number(req.params.id);
      if (!Number.isInteger(assetId)) {
        res.status(400).json({ error: 'Invalid asset ID.' });
        return;
      }
      const deleted = await deleteAsset(req.dbUser!.id, req.dbUser!.email, assetId);
      if (!deleted) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      res.json({ deleted: true });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to delete asset.' });
    }
  });

  // Authorized Scanning
  app.get('/api/scans', requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listScans(req.dbUser!.id);
      res.json({ scans: rows });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load scans.' });
    }
  });

  app.post('/api/scans', requireAuth, async (req: AuthRequest, res) => {
    try {
      const dbUser = req.dbUser!;
      const assetId = Number(req.body?.assetId);
      const scannerEngine = req.body?.scannerEngine as ScannerEngine;
      const validEngines: ScannerEngine[] = ['nmap_discovery', 'owasp_zap_passive', 'semgrep_sast'];

      if (!Number.isInteger(assetId) || !validEngines.includes(scannerEngine)) {
        res.status(400).json({ error: 'Valid authorized assetId and scannerEngine are required.' });
        return;
      }

      const result = await executeAuthorizedScan({
        userId: dbUser.id,
        actorEmail: dbUser.email,
        assetId,
        scannerEngine,
        sourceCode: typeof req.body?.sourceCode === 'string' ? req.body.sourceCode : undefined,
        sourceFileLabel:
          typeof req.body?.sourceFileLabel === 'string' ? req.body.sourceFileLabel : undefined,
      });

      res.status(201).json(result);
    } catch (error) {
      if (error instanceof AuthorizationRequiredError) {
        res.status(403).json({ error: error.message });
        return;
      }
      console.error('Scan execution error:', error);
      res.status(500).json({ error: error instanceof Error ? error.message : 'Scan execution failed.' });
    }
  });

  // Vulnerabilities & Safe Validation
  app.get('/api/vulnerabilities', requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listVulnerabilities(req.dbUser!.id);
      res.json({ vulnerabilities: rows });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load findings.' });
    }
  });

  app.patch('/api/vulnerabilities/:id/status', requireAuth, async (req: AuthRequest, res) => {
    try {
      const vulnId = Number(req.params.id);
      const status = req.body?.status;
      if (
        !Number.isInteger(vulnId) ||
        !['open', 'validated', 'false_positive', 'remediated'].includes(status)
      ) {
        res.status(400).json({ error: 'Invalid vulnerability ID or status.' });
        return;
      }
      const updated = await updateVulnerabilityStatus(
        req.dbUser!.id,
        req.dbUser!.email,
        vulnId,
        status,
      );
      if (!updated) {
        res.status(404).json({ error: 'Finding not found.' });
        return;
      }
      res.json({ vulnerability: updated });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update finding.' });
    }
  });

  app.post('/api/vulnerabilities/:id/validate', requireAuth, async (req: AuthRequest, res) => {
    try {
      const vulnId = Number(req.params.id);
      const approvalConfirmed = req.body?.approvalConfirmed === true;
      if (!Number.isInteger(vulnId)) {
        res.status(400).json({ error: 'Invalid finding ID.' });
        return;
      }
      if (!approvalConfirmed) {
        res.status(400).json({
          error: 'Explicit non-destructive validation approval is required.',
        });
        return;
      }
      const updated = await executeSafeValidation({
        userId: req.dbUser!.id,
        actorEmail: req.dbUser!.email,
        vulnId,
        approvalConfirmed,
      });
      if (!updated) {
        res.status(404).json({ error: 'Finding not found.' });
        return;
      }
      res.json({ vulnerability: updated });
    } catch (error) {
      res.status(403).json({
        error: error instanceof Error ? error.message : 'Safe validation blocked or failed.',
      });
    }
  });

  // AI Security Analyst (Gemini)
  app.post('/api/ai/analyze/:vulnId', requireAuth, async (req: AuthRequest, res) => {
    try {
      const vulnId = Number(req.params.vulnId);
      if (!Number.isInteger(vulnId)) {
        res.status(400).json({ error: 'Invalid finding ID.' });
        return;
      }
      const result = await analyzeFindingWithGemini({
        userId: req.dbUser!.id,
        actorEmail: req.dbUser!.email,
        vulnId,
      });
      res.json(result);
    } catch (error) {
      console.error('AI analysis failed:', error);
      res.status(500).json({
        error: error instanceof Error ? error.message : 'AI Security Analyst failed to complete.',
      });
    }
  });

  app.post('/api/ai/copilot', requireAuth, async (req: AuthRequest, res) => {
    try {
      const question = String(req.body?.question || '').trim();
      if (!question) {
        res.status(400).json({ error: 'Please enter a security question.' });
        return;
      }
      const result = await askSecurityCopilot({
        userId: req.dbUser!.id,
        actorEmail: req.dbUser!.email,
        question,
      });
      res.json(result);
    } catch (error) {
      console.error('AI copilot failed:', error);
      res.status(500).json({
        error: error instanceof Error ? error.message : 'AI Security Analyst query failed.',
      });
    }
  });

  // Reports & Audit Logs
  app.get('/api/reports', requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listReports(req.dbUser!.id);
      res.json({ reports: rows });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load reports.' });
    }
  });

  app.post('/api/reports', requireAuth, async (req: AuthRequest, res) => {
    try {
      const title = String(req.body?.title || '').trim();
      const useAiSummary = req.body?.useAiSummary !== false;
      const report = await createSecurityReport({
        userId: req.dbUser!.id,
        actorEmail: req.dbUser!.email,
        title,
        useAiSummary,
      });
      res.status(201).json({ report });
    } catch (error) {
      console.error('Report generation failed:', error);
      res.status(500).json({
        error: error instanceof Error ? error.message : 'Failed to generate security report.',
      });
    }
  });

  app.get('/api/audit-logs', requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listAuditLogs(req.dbUser!.id, 100);
      res.json({ auditLogs: rows });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load audit logs.' });
    }
  });

  return app;
}

async function startServer() {
  const app = createApp();
  const port = Number(process.env['PORT'] || 3000);

  if (process.env['NODE_ENV'] !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`CyberSecOS server listening on http://0.0.0.0:${port}`);
  });
}

// Only start listening when executed directly (allows unit/integration tests to import createApp cleanly)
const isDirectExecution = process.argv[1]?.endsWith('server.ts');
if (isDirectExecution) {
  startServer().catch((err) => {
    console.error('Fatal server startup error:', err);
    process.exit(1);
  });
}
