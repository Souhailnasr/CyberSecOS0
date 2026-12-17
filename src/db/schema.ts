import { relations } from 'drizzle-orm';
import { boolean, integer, pgTable, serial, text, timestamp } from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('Security Analyst'),
  role: text('role').notNull().default('lead_analyst'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const assets = pgTable('assets', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  name: text('name').notNull(),
  assetType: text('asset_type').notNull(), // 'domain' | 'ip_address' | 'application' | 'repository'
  targetValue: text('target_value').notNull(),
  environment: text('environment').notNull().default('staging'),
  criticality: text('criticality').notNull().default('high'),
  authorized: boolean('authorized').notNull().default(false),
  authorizationRef: text('authorization_ref').notNull(),
  authorizedBy: text('authorized_by').notNull(),
  validFrom: text('valid_from').notNull(),
  validUntil: text('valid_until').notNull(),
  scopeInclude: text('scope_include').notNull(),
  scopeExclude: text('scope_exclude').notNull(),
  isDemo: boolean('is_demo').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const scans = pgTable('scans', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  assetId: integer('asset_id')
    .references(() => assets.id, { onDelete: 'cascade' })
    .notNull(),
  scannerEngine: text('scanner_engine').notNull(), // 'nmap_discovery' | 'owasp_zap_passive' | 'semgrep_sast'
  scanProfile: text('scan_profile').notNull(),
  status: text('status').notNull().default('completed'), // 'queued' | 'running' | 'completed' | 'blocked'
  findingsCount: integer('findings_count').notNull().default(0),
  durationMs: integer('duration_ms').notNull().default(0),
  summary: text('summary').notNull(),
  isDemo: boolean('is_demo').notNull().default(false),
  startedAt: timestamp('started_at').defaultNow().notNull(),
  completedAt: timestamp('completed_at').defaultNow(),
});

export const vulnerabilities = pgTable('vulnerabilities', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  assetId: integer('asset_id')
    .references(() => assets.id, { onDelete: 'cascade' })
    .notNull(),
  scanId: integer('scan_id').references(() => scans.id, { onDelete: 'set null' }),
  title: text('title').notNull(),
  severity: text('severity').notNull(), // 'critical' | 'high' | 'medium' | 'low' | 'info'
  cvssScore: text('cvss_score').notNull(),
  cweId: text('cwe_id').notNull(),
  scannerSource: text('scanner_source').notNull(), // 'Nmap' | 'OWASP ZAP' | 'Semgrep'
  affectedComponent: text('affected_component').notNull(),
  evidence: text('evidence').notNull(),
  remediation: text('remediation').notNull(),
  status: text('status').notNull().default('open'), // 'open' | 'validated' | 'false_positive' | 'remediated'
  validationStatus: text('validation_status').notNull().default('not_validated'), // 'not_validated' | 'verified_safe' | 'inconclusive'
  validationNotes: text('validation_notes'),
  aiAnalysisJson: text('ai_analysis_json'),
  isDemo: boolean('is_demo').notNull().default(false),
  detectedAt: timestamp('detected_at').defaultNow().notNull(),
});

export const reports = pgTable('reports', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  title: text('title').notNull(),
  scopeSummary: text('scope_summary').notNull(),
  executiveSummary: text('executive_summary').notNull(),
  totalFindings: integer('total_findings').notNull().default(0),
  criticalCount: integer('critical_count').notNull().default(0),
  highCount: integer('high_count').notNull().default(0),
  securityScore: integer('security_score').notNull().default(100),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id, { onDelete: 'cascade' })
    .notNull(),
  actorEmail: text('actor_email').notNull(),
  action: text('action').notNull(),
  targetResource: text('target_resource').notNull(),
  details: text('details').notNull(),
  outcome: text('outcome').notNull().default('allowed'), // 'allowed' | 'blocked'
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  assets: many(assets),
  scans: many(scans),
  vulnerabilities: many(vulnerabilities),
  reports: many(reports),
  auditLogs: many(auditLogs),
}));

export const assetsRelations = relations(assets, ({ one, many }) => ({
  owner: one(users, { fields: [assets.userId], references: [users.id] }),
  scans: many(scans),
  vulnerabilities: many(vulnerabilities),
}));

export const scansRelations = relations(scans, ({ one, many }) => ({
  owner: one(users, { fields: [scans.userId], references: [users.id] }),
  asset: one(assets, { fields: [scans.assetId], references: [assets.id] }),
  vulnerabilities: many(vulnerabilities),
}));

export const vulnerabilitiesRelations = relations(vulnerabilities, ({ one }) => ({
  owner: one(users, { fields: [vulnerabilities.userId], references: [users.id] }),
  asset: one(assets, { fields: [vulnerabilities.assetId], references: [assets.id] }),
  scan: one(scans, { fields: [vulnerabilities.scanId], references: [scans.id] }),
}));
