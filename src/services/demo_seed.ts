import { eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { assets, auditLogs, reports, scans, vulnerabilities } from '../db/schema.ts';

export async function seedDemoWorkspaceForUser(userId: number, actorEmail: string) {
  const existing = await db.select().from(assets).where(eq(assets.userId, userId)).limit(1);
  if (existing.length > 0) {
    return { seeded: false, message: 'Workspace already contains assets.' };
  }

  const today = new Date().toISOString().slice(0, 10);
  const nextYear = new Date(Date.now() + 180 * 86400 * 1000).toISOString().slice(0, 10);

  const [apiAsset, webAsset, repoAsset, unauthAsset] = await db
    .insert(assets)
    .values([
      {
        userId,
        name: '[Demo] Core Payment Gateway API',
        assetType: 'application',
        targetValue: 'https://api-staging.acme-fintech.internal',
        environment: 'staging',
        criticality: 'critical',
        authorized: true,
        authorizationRef: 'AUTH-DEMO-2026-01',
        authorizedBy: 'CISO Office (Demo)',
        validFrom: today,
        validUntil: nextYear,
        scopeInclude: '/v1/*, /v2/*, TLS 443',
        scopeExclude: '/v1/settlement/wire, DoS/Load testing',
        isDemo: true,
      },
      {
        userId,
        name: '[Demo] Customer Identity Edge',
        assetType: 'domain',
        targetValue: 'auth-lab.acme-fintech.internal',
        environment: 'staging',
        criticality: 'high',
        authorized: true,
        authorizationRef: 'AUTH-DEMO-2026-02',
        authorizedBy: 'Platform Security Lead (Demo)',
        validFrom: today,
        validUntil: nextYear,
        scopeInclude: 'HTTPS 443, OIDC endpoints',
        scopeExclude: 'Brute-force credential stuffing',
        isDemo: true,
      },
      {
        userId,
        name: '[Demo] Billing Service Repository',
        assetType: 'repository',
        targetValue: 'github.com/acme-demo/billing-service',
        environment: 'development',
        criticality: 'high',
        authorized: true,
        authorizationRef: 'AUTH-DEMO-2026-03',
        authorizedBy: 'AppSec Team (Demo)',
        validFrom: today,
        validUntil: nextYear,
        scopeInclude: 'src/**/*.ts, sql/*.sql',
        scopeExclude: 'vendor/, dist/',
        isDemo: true,
      },
      {
        userId,
        name: '[Demo] Legacy Partner Portal (Unscoped)',
        assetType: 'ip_address',
        targetValue: '198.51.100.42',
        environment: 'production',
        criticality: 'medium',
        authorized: false,
        authorizationRef: 'PENDING-APPROVAL',
        authorizedBy: 'Awaiting Sign-Off',
        validFrom: today,
        validUntil: today,
        scopeInclude: 'None until signed',
        scopeExclude: 'All active testing prohibited',
        isDemo: true,
      },
    ])
    .returning();

  const [scanZap, scanNmap, scanSemgrep] = await db
    .insert(scans)
    .values([
      {
        userId,
        assetId: apiAsset.id,
        scannerEngine: 'owasp_zap_passive',
        scanProfile: 'OWASP ZAP Passive Header & TLS Posture',
        status: 'completed',
        findingsCount: 2,
        durationMs: 1420,
        summary: '[Demo] Passive HTTP header and cookie security inspection completed.',
        isDemo: true,
      },
      {
        userId,
        assetId: webAsset.id,
        scannerEngine: 'nmap_discovery',
        scanProfile: 'Nmap Authorized Service Discovery (Non-Destructive)',
        status: 'completed',
        findingsCount: 2,
        durationMs: 2190,
        summary: '[Demo] Authorized service discovery completed on ports 443 and 5432.',
        isDemo: true,
      },
      {
        userId,
        assetId: repoAsset.id,
        scannerEngine: 'semgrep_sast',
        scanProfile: 'Semgrep Static Analysis Rule Pack',
        status: 'completed',
        findingsCount: 2,
        durationMs: 890,
        summary: '[Demo] Static analysis completed across TypeScript billing handlers.',
        isDemo: true,
      },
    ])
    .returning();

  await db.insert(vulnerabilities).values([
    {
      userId,
      assetId: repoAsset.id,
      scanId: scanSemgrep.id,
      title: '[Demo] Parameterized Query Bypass in Invoice Lookup',
      severity: 'critical',
      cvssScore: '9.1',
      cweId: 'CWE-89',
      scannerSource: 'Semgrep',
      affectedComponent: 'src/handlers/invoices.ts:48',
      evidence:
        'Rule semgrep.sql-string-interpolation matched: db.query(`SELECT * FROM invoices WHERE account_id = \'${req.params.id}\'`)',
      remediation:
        'Use Drizzle ORM parameterized eq() filters or bound SQL parameters ($1) instead of string interpolation.',
      status: 'open',
      validationStatus: 'not_validated',
      isDemo: true,
    },
    {
      userId,
      assetId: webAsset.id,
      scanId: scanNmap.id,
      title: '[Demo] PostgreSQL Service Listener Reachable Outside Private Subnet',
      severity: 'high',
      cvssScore: '7.8',
      cweId: 'CWE-284',
      scannerSource: 'Nmap',
      affectedComponent: 'auth-lab.acme-fintech.internal:5432/tcp',
      evidence: 'TCP service discovery banner identified PostgreSQL 16 listener on 5432/tcp.',
      remediation:
        'Bind PostgreSQL to private VPC subnet or Cloud SQL Unix socket and restrict ingress security groups.',
      status: 'validated',
      validationStatus: 'verified_safe',
      validationNotes:
        'Non-destructive service posture check confirmed port visibility without authentication probing.',
      isDemo: true,
    },
    {
      userId,
      assetId: repoAsset.id,
      scanId: scanSemgrep.id,
      title: '[Demo] Hardcoded Webhook Signing Secret in Staging Config',
      severity: 'high',
      cvssScore: '7.5',
      cweId: 'CWE-798',
      scannerSource: 'Semgrep',
      affectedComponent: 'src/config/webhooks.ts:14',
      evidence:
        'Rule semgrep.hardcoded-credential matched literal assignment: const webhookSecret = "whsec_demo_9918273645abcdef"',
      remediation:
        'Rotate the webhook secret immediately and load it exclusively from process.env / Secret Manager.',
      status: 'open',
      validationStatus: 'not_validated',
      isDemo: true,
    },
    {
      userId,
      assetId: apiAsset.id,
      scanId: scanZap.id,
      title: '[Demo] Missing Content-Security-Policy & HSTS Enforcement Headers',
      severity: 'medium',
      cvssScore: '5.4',
      cweId: 'CWE-693',
      scannerSource: 'OWASP ZAP',
      affectedComponent: 'https://api-staging.acme-fintech.internal',
      evidence:
        'Passive response audit observed missing Strict-Transport-Security and Content-Security-Policy headers.',
      remediation:
        'Enforce Strict-Transport-Security: max-age=31536000; includeSubDomains and strict CSP directives at API gateway.',
      status: 'open',
      validationStatus: 'not_validated',
      isDemo: true,
    },
    {
      userId,
      assetId: webAsset.id,
      scanId: scanNmap.id,
      title: '[Demo] Legacy TLS 1.1 Protocol Accepted on Edge Load Balancer',
      severity: 'medium',
      cvssScore: '5.3',
      cweId: 'CWE-326',
      scannerSource: 'Nmap',
      affectedComponent: 'auth-lab.acme-fintech.internal:443/tcp',
      evidence: 'TLS cipher enumeration observed TLSv1.1 negotiation support alongside TLSv1.3.',
      remediation: 'Update load balancer SSL policy to TLS 1.2 minimum (preferring TLS 1.3).',
      status: 'remediated',
      validationStatus: 'verified_safe',
      validationNotes: 'Verified updated TLS 1.2+ policy configuration.',
      isDemo: true,
    },
    {
      userId,
      assetId: apiAsset.id,
      scanId: scanZap.id,
      title: '[Demo] Verbose Server Software Version Banner Exposed',
      severity: 'low',
      cvssScore: '3.1',
      cweId: 'CWE-200',
      scannerSource: 'OWASP ZAP',
      affectedComponent: 'https://api-staging.acme-fintech.internal (Server header)',
      evidence: 'Response header included "Server: nginx/1.24.0 (Ubuntu)".',
      remediation: 'Enable server_tokens off in nginx ingress configuration.',
      status: 'open',
      validationStatus: 'not_validated',
      isDemo: true,
    },
  ]);

  await db.insert(reports).values({
    userId,
    title: '[Demo] Q4 Authorized Staging Security Assessment',
    scopeSummary:
      '3 authorized demo targets: Core Payment Gateway API, Customer Identity Edge, Billing Service Repository',
    executiveSummary:
      '[Demo Data] Baseline non-destructive assessment across three authorized staging targets identified one critical SQL query interpolation defect in the Billing Service Repository (#1) and two high-severity configuration exposures. Prioritizing parameterized Drizzle ORM queries, secret rotation, and network isolation of port 5432 will raise workspace posture above 85/100.',
    totalFindings: 6,
    criticalCount: 1,
    highCount: 2,
    securityScore: 64,
  });

  await db.insert(auditLogs).values([
    {
      userId,
      actorEmail,
      action: 'DEMO_WORKSPACE_SEEDED',
      targetResource: 'CyberSecOS Demo Environment',
      details:
        'Loaded clearly marked [Demo] authorized assets, baseline Nmap/ZAP/Semgrep findings, and sample report.',
      outcome: 'allowed',
    },
    {
      userId,
      actorEmail,
      action: 'AUTHORIZATION_CHECK_ENFORCED',
      targetResource: `${unauthAsset.name} (${unauthAsset.targetValue})`,
      details: 'Target marked unauthorized (PENDING-APPROVAL); active and passive scans remain locked.',
      outcome: 'blocked',
    },
  ]);

  return { seeded: true };
}
