import { desc, eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { assets, reports, vulnerabilities } from '../db/schema.ts';
import { generateExecutiveSummaryWithAi } from './ai_analysis.ts';
import { recordAuditLog } from './audit.ts';

export function calculateSecurityScore(
  findings: Array<{ severity: string; status: string }>,
): number {
  const active = findings.filter(
    (f) => f.status !== 'remediated' && f.status !== 'false_positive',
  );
  if (active.length === 0) return 100;

  let penalty = 0;
  for (const f of active) {
    switch (f.severity) {
      case 'critical':
        penalty += 18;
        break;
      case 'high':
        penalty += 10;
        break;
      case 'medium':
        penalty += 5;
        break;
      case 'low':
        penalty += 2;
        break;
      default:
        penalty += 0;
    }
  }
  return Math.max(12, Math.min(100, 100 - penalty));
}

export async function listReports(userId: number) {
  try {
    return await db
      .select()
      .from(reports)
      .where(eq(reports.userId, userId))
      .orderBy(desc(reports.createdAt));
  } catch (error) {
    console.error('Failed to list reports:', error);
    throw new Error('Failed to load security reports.', { cause: error });
  }
}

export async function createSecurityReport(params: {
  userId: number;
  actorEmail: string;
  title: string;
  useAiSummary?: boolean;
}) {
  const [userAssets, userVulns] = await Promise.all([
    db.select().from(assets).where(eq(assets.userId, params.userId)),
    db.select().from(vulnerabilities).where(eq(vulnerabilities.userId, params.userId)),
  ]);

  const activeVulns = userVulns.filter(
    (v) => v.status !== 'remediated' && v.status !== 'false_positive',
  );
  const criticalCount = activeVulns.filter((v) => v.severity === 'critical').length;
  const highCount = activeVulns.filter((v) => v.severity === 'high').length;
  const securityScore = calculateSecurityScore(userVulns);

  const authorizedAssets = userAssets.filter((a) => a.authorized);
  const scopeSummary =
    authorizedAssets.length > 0
      ? `${authorizedAssets.length} authorized target(s): ${authorizedAssets
          .slice(0, 4)
          .map((a) => a.name)
          .join(', ')}${authorizedAssets.length > 4 ? ` (+${authorizedAssets.length - 4} more)` : ''}`
      : 'No active authorized assets registered';

  let executiveSummary = `Assessment covered ${userAssets.length} registered asset(s) (${authorizedAssets.length} actively authorized) and evaluated ${userVulns.length} normalized security finding(s). Current security posture score stands at ${securityScore}/100, with ${criticalCount} critical and ${highCount} high-severity open findings requiring prioritized remediation.`;

  if (params.useAiSummary && process.env['GEMINI_API_KEY']) {
    try {
      executiveSummary = await generateExecutiveSummaryWithAi({
        securityScore,
        assetsCount: userAssets.length,
        findings: userVulns,
      });
    } catch (err) {
      console.warn('Falling back to deterministic report summary:', err);
    }
  }

  const [report] = await db
    .insert(reports)
    .values({
      userId: params.userId,
      title: params.title.trim() || `Security Posture Report (${new Date().toISOString().slice(0, 10)})`,
      scopeSummary,
      executiveSummary,
      totalFindings: userVulns.length,
      criticalCount,
      highCount,
      securityScore,
    })
    .returning();

  await recordAuditLog({
    userId: params.userId,
    actorEmail: params.actorEmail,
    action: 'REPORT_GENERATED',
    targetResource: report.title,
    details: `Generated report snapshot (#${report.id}) covering ${report.totalFindings} finding(s); Security Score ${report.securityScore}/100.`,
    outcome: 'allowed',
  });

  return report;
}
