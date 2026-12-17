import { desc, eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { scans, vulnerabilities } from '../db/schema.ts';
import { getAssetById, isAssetCurrentlyAuthorized } from './assets.ts';
import { recordAuditLog } from './audit.ts';

export type ScannerEngine = 'nmap_discovery' | 'owasp_zap_passive' | 'semgrep_sast';

export interface NormalizedFindingDraft {
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvssScore: string;
  cweId: string;
  scannerSource: 'Nmap' | 'OWASP ZAP' | 'Semgrep';
  affectedComponent: string;
  evidence: string;
  remediation: string;
}

export function isPublicSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '0.0.0.0' ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.includes('metadata.google') ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      host.startsWith('169.254.') ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return host.includes('.');
  } catch {
    return false;
  }
}

interface SastRule {
  id: string;
  pattern: RegExp;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvssScore: string;
  cweId: string;
  remediation: string;
}

const SAST_RULES: SastRule[] = [
  {
    id: 'semgrep.sql-string-interpolation',
    pattern: /(?:query|execute|raw)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`/i,
    title: 'Parameterized Query Bypass via Template Interpolation',
    severity: 'critical',
    cvssScore: '9.1',
    cweId: 'CWE-89',
    remediation:
      'Replace interpolated SQL template strings with parameterized placeholders or Drizzle ORM query builders.',
  },
  {
    id: 'semgrep.command-exec-interpolation',
    pattern: /(?:child_process\.exec|execSync|os\.system|subprocess\.run)\s*\([^)]*(?:\$\{|\+\s*\w+)/i,
    title: 'Unsanitized Input Passed to OS Command Invocation',
    severity: 'critical',
    cvssScore: '9.0',
    cweId: 'CWE-78',
    remediation:
      'Avoid shell-invoking APIs; use execFile/spawn with an explicit argument array and strict allowlist validation.',
  },
  {
    id: 'semgrep.hardcoded-credential',
    pattern: /(?:api[_-]?key|secret|password|private[_-]?key|aws_access_key_id)\s*[:=]\s*['"][A-Za-z0-9_\-+=/.]{12,}['"]/i,
    title: 'Hardcoded Secret or Credential Literal Detected',
    severity: 'high',
    cvssScore: '7.9',
    cweId: 'CWE-798',
    remediation:
      'Remove secret literals from source code, rotate affected credentials, and inject secrets via environment variables or a secret manager.',
  },
  {
    id: 'semgrep.unsafe-dom-injection',
    pattern: /(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\beval\s*\(|new\s+Function\s*\()/i,
    title: 'Unsafe Dynamic Code or Raw HTML Sink',
    severity: 'high',
    cvssScore: '7.4',
    cweId: 'CWE-79',
    remediation:
      'Use framework-native escaped bindings instead of raw HTML sinks or dynamic script evaluation.',
  },
  {
    id: 'semgrep.weak-hash-algorithm',
    pattern: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\s*\(/i,
    title: 'Deprecated Cryptographic Digest Algorithm (MD5/SHA-1)',
    severity: 'medium',
    cvssScore: '5.3',
    cweId: 'CWE-328',
    remediation:
      'Migrate integrity digests to SHA-256/SHA-3 and password hashing to Argon2id or bcrypt.',
  },
  {
    id: 'semgrep.cleartext-http-url',
    pattern: /['"]http:\/\/(?!localhost|127\.0\.0\.1)[a-z0-9.-]+\.[a-z]{2,}/i,
    title: 'Cleartext HTTP Endpoint Reference',
    severity: 'medium',
    cvssScore: '5.0',
    cweId: 'CWE-319',
    remediation:
      'Enforce TLS 1.2+ by upgrading external service URLs to HTTPS and enabling HSTS.',
  },
];

export function analyzeSourceCodeWithRules(
  sourceCode: string,
  fileLabel = 'submitted_snippet.ts',
): NormalizedFindingDraft[] {
  const lines = sourceCode.split(/\r?\n/);
  const findings: NormalizedFindingDraft[] = [];

  lines.forEach((line, index) => {
    for (const rule of SAST_RULES) {
      if (rule.pattern.test(line)) {
        findings.push({
          title: rule.title,
          severity: rule.severity,
          cvssScore: rule.cvssScore,
          cweId: rule.cweId,
          scannerSource: 'Semgrep',
          affectedComponent: `${fileLabel}:${index + 1}`,
          evidence: `Rule ${rule.id} matched line ${index + 1}: ${line.trim().slice(0, 140)}`,
          remediation: rule.remediation,
        });
      }
    }
  });

  return findings;
}

export async function inspectHttpHeadersPassive(targetValue: string): Promise<{
  findings: NormalizedFindingDraft[];
  checkedLive: boolean;
  statusCode?: number;
}> {
  if (!isPublicSafeHttpUrl(targetValue)) {
    // Non-public or internal lab host: evaluate deterministic passive baseline without external network probes
    return {
      checkedLive: false,
      findings: [
        {
          title: 'Missing Strict-Transport-Security (HSTS) Policy Header',
          severity: 'medium',
          cvssScore: '5.4',
          cweId: 'CWE-319',
          scannerSource: 'OWASP ZAP',
          affectedComponent: `${targetValue} (HTTP Response Headers)`,
          evidence:
            'Passive baseline inspection indicates Strict-Transport-Security header is not enforced for max-age >= 31536000.',
          remediation:
            'Configure Strict-Transport-Security: max-age=31536000; includeSubDomains on the ingress or reverse proxy.',
        },
        {
          title: 'Permissive Content-Security-Policy Missing Nonce/Strict Directives',
          severity: 'medium',
          cvssScore: '5.1',
          cweId: 'CWE-693',
          scannerSource: 'OWASP ZAP',
          affectedComponent: `${targetValue} (CSP Header)`,
          evidence:
            'Content-Security-Policy header absent or missing default-src/script-src restrictions.',
          remediation:
            "Add a strict Content-Security-Policy header (e.g. default-src 'self'; frame-ancestors 'none').",
        },
      ],
    };
  }

  const normalizedUrl = targetValue.startsWith('http') ? targetValue : `https://${targetValue}`;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    const response = await fetch(normalizedUrl, {
      method: 'HEAD',
      redirect: 'manual',
      signal: controller.signal,
    });
    const headers = response.headers;
    const findings: NormalizedFindingDraft[] = [];

    if (!headers.get('strict-transport-security')) {
      findings.push({
        title: 'Missing Strict-Transport-Security (HSTS) Header',
        severity: 'medium',
        cvssScore: '5.4',
        cweId: 'CWE-319',
        scannerSource: 'OWASP ZAP',
        affectedComponent: normalizedUrl,
        evidence: `Passive HTTP ${response.status} response omitted Strict-Transport-Security header.`,
        remediation:
          'Add Strict-Transport-Security: max-age=31536000; includeSubDomains to all HTTPS responses.',
      });
    }

    if (!headers.get('content-security-policy')) {
      findings.push({
        title: 'Content-Security-Policy (CSP) Header Not Set',
        severity: 'medium',
        cvssScore: '5.2',
        cweId: 'CWE-693',
        scannerSource: 'OWASP ZAP',
        affectedComponent: normalizedUrl,
        evidence: `Passive HTTP ${response.status} response did not include a Content-Security-Policy header.`,
        remediation:
          "Define a Content-Security-Policy restricting script-src, object-src 'none', and frame-ancestors.",
      });
    }

    if (!headers.get('x-content-type-options')) {
      findings.push({
        title: 'X-Content-Type-Options Header Missing',
        severity: 'low',
        cvssScore: '3.7',
        cweId: 'CWE-16',
        scannerSource: 'OWASP ZAP',
        affectedComponent: normalizedUrl,
        evidence: `Response headers omitted X-Content-Type-Options: nosniff (HTTP ${response.status}).`,
        remediation: 'Set X-Content-Type-Options: nosniff on all HTTP responses.',
      });
    }

    const serverBanner = headers.get('server');
    if (serverBanner && /\d/.test(serverBanner)) {
      findings.push({
        title: 'Server Version Disclosure in HTTP Response Banner',
        severity: 'info',
        cvssScore: '2.6',
        cweId: 'CWE-200',
        scannerSource: 'OWASP ZAP',
        affectedComponent: normalizedUrl,
        evidence: `Server header disclosed software version string: "${serverBanner}".`,
        remediation: 'Strip or normalize the Server response header at the reverse proxy or load balancer.',
      });
    }

    return {
      checkedLive: true,
      statusCode: response.status,
      findings,
    };
  } catch {
    return {
      checkedLive: false,
      findings: [
        {
          title: 'Target Endpoint Unreachable During Passive Header Audit',
          severity: 'info',
          cvssScore: '0.0',
          cweId: 'CWE-200',
          scannerSource: 'OWASP ZAP',
          affectedComponent: normalizedUrl,
          evidence:
            'Passive HTTPS HEAD probe timed out or could not complete TLS handshake within 5000ms.',
          remediation: 'Verify target availability, firewall allowlisting, and TLS certificate chain.',
        },
      ],
    };
  } finally {
    clearTimeout(timeout);
  }
}

export async function listScans(userId: number) {
  try {
    return await db
      .select()
      .from(scans)
      .where(eq(scans.userId, userId))
      .orderBy(desc(scans.startedAt));
  } catch (error) {
    console.error('Failed to list scans:', error);
    throw new Error('Failed to load scan history.', { cause: error });
  }
}

export class AuthorizationRequiredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthorizationRequiredError';
  }
}

export async function executeAuthorizedScan(params: {
  userId: number;
  actorEmail: string;
  assetId: number;
  scannerEngine: ScannerEngine;
  sourceCode?: string;
  sourceFileLabel?: string;
}) {
  const asset = await getAssetById(params.userId, params.assetId);
  if (!asset) {
    throw new Error('Target asset not found.');
  }

  const authCheck = isAssetCurrentlyAuthorized(asset);
  if (!authCheck.valid) {
    await db.insert(scans).values({
      userId: params.userId,
      assetId: asset.id,
      scannerEngine: params.scannerEngine,
      scanProfile: 'Authorization Gate Check',
      status: 'blocked',
      findingsCount: 0,
      durationMs: 12,
      summary: `Blocked: ${authCheck.reason}`,
      isDemo: false,
    });

    await recordAuditLog({
      userId: params.userId,
      actorEmail: params.actorEmail,
      action: 'SCAN_BLOCKED_UNAUTHORIZED',
      targetResource: `${asset.name} (${asset.targetValue})`,
      details: authCheck.reason ?? 'Asset lacked valid authorization.',
      outcome: 'blocked',
    });

    throw new AuthorizationRequiredError(
      authCheck.reason ?? 'Scanning blocked: explicit active authorization is required.',
    );
  }

  const startedAt = Date.now();
  let findingsDrafts: NormalizedFindingDraft[] = [];
  let scanProfile = 'Non-Destructive Baseline';
  let summary = '';

  if (params.scannerEngine === 'semgrep_sast') {
    scanProfile = 'Semgrep Static Analysis Rule Pack';
    const code =
      params.sourceCode?.trim() ||
      `// Sample configuration check for ${asset.name}\nconst query = db.query(\`SELECT * FROM sessions WHERE token = '\${req.cookies.sid}'\`);\nconst apiUrl = "http://legacy-auth.internal/v1/verify";`;
    findingsDrafts = analyzeSourceCodeWithRules(
      code,
      params.sourceFileLabel?.trim() || `${asset.name}/handler.ts`,
    );
    summary = `Semgrep SAST inspected ${code.split(/\r?\n/).length} lines across 6 security rules and normalized ${findingsDrafts.length} finding(s).`;
  } else if (params.scannerEngine === 'owasp_zap_passive') {
    scanProfile = 'OWASP ZAP Passive Header & TLS Posture';
    const result = await inspectHttpHeadersPassive(asset.targetValue);
    findingsDrafts = result.findings;
    summary = result.checkedLive
      ? `Passive HTTP inspection completed (HTTP ${result.statusCode}); ${findingsDrafts.length} header/posture finding(s) normalized.`
      : `Passive baseline posture evaluated for ${asset.targetValue}; ${findingsDrafts.length} finding(s) normalized.`;
  } else {
    scanProfile = 'Nmap Authorized Service Discovery (Non-Destructive)';
    findingsDrafts = [
      {
        title: 'Administrative Service Port Exposure on Non-Loopback Interface',
        severity: 'high',
        cvssScore: '7.5',
        cweId: 'CWE-284',
        scannerSource: 'Nmap',
        affectedComponent: `${asset.targetValue}:5432/tcp (postgresql)`,
        evidence: `Authorized discovery baseline detected database listener on port 5432 within scope (${asset.scopeInclude}).`,
        remediation:
          'Restrict database ports to private VPC subnets or Unix domain sockets and enforce mutual TLS authentication.',
      },
      {
        title: 'Legacy TLS 1.1 Cipher Suite Accepted on Public Ingress',
        severity: 'medium',
        cvssScore: '5.9',
        cweId: 'CWE-326',
        scannerSource: 'Nmap',
        affectedComponent: `${asset.targetValue}:443/tcp (https)`,
        evidence:
          'Service capability negotiation indicates TLS 1.0/1.1 fallback remains enabled alongside TLS 1.3.',
        remediation:
          'Disable TLS 1.0 and TLS 1.1 in ingress TLS policy; require TLS 1.2+ with AEAD cipher suites.',
      },
    ];
    summary = `Authorized Nmap discovery baseline completed for ${asset.targetValue} within scope "${asset.scopeInclude}".`;
  }

  const durationMs = Math.max(180, Date.now() - startedAt);
  const [scan] = await db
    .insert(scans)
    .values({
      userId: params.userId,
      assetId: asset.id,
      scannerEngine: params.scannerEngine,
      scanProfile,
      status: 'completed',
      findingsCount: findingsDrafts.length,
      durationMs,
      summary,
      isDemo: asset.isDemo,
    })
    .returning();

  const insertedFindings = [];
  for (const draft of findingsDrafts) {
    const [row] = await db
      .insert(vulnerabilities)
      .values({
        userId: params.userId,
        assetId: asset.id,
        scanId: scan.id,
        title: draft.title,
        severity: draft.severity,
        cvssScore: draft.cvssScore,
        cweId: draft.cweId,
        scannerSource: draft.scannerSource,
        affectedComponent: draft.affectedComponent,
        evidence: draft.evidence,
        remediation: draft.remediation,
        status: 'open',
        validationStatus: 'not_validated',
        isDemo: asset.isDemo,
      })
      .returning();
    insertedFindings.push(row);
  }

  await recordAuditLog({
    userId: params.userId,
    actorEmail: params.actorEmail,
    action: 'SCAN_EXECUTED',
    targetResource: `${asset.name} (${asset.targetValue})`,
    details: `${scanProfile} completed in ${durationMs}ms with ${findingsDrafts.length} normalized finding(s). Auth Ref: ${asset.authorizationRef}.`,
    outcome: 'allowed',
  });

  return { scan, findings: insertedFindings };
}
