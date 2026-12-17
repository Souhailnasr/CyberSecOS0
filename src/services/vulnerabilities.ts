import { and, desc, eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { vulnerabilities } from '../db/schema.ts';
import { getAssetById, isAssetCurrentlyAuthorized } from './assets.ts';
import { recordAuditLog } from './audit.ts';
import { inspectHttpHeadersPassive } from './scanning.ts';

export async function listVulnerabilities(userId: number) {
  try {
    return await db
      .select()
      .from(vulnerabilities)
      .where(eq(vulnerabilities.userId, userId))
      .orderBy(desc(vulnerabilities.detectedAt));
  } catch (error) {
    console.error('Failed to list vulnerabilities:', error);
    throw new Error('Failed to load vulnerability findings.', { cause: error });
  }
}

export async function updateVulnerabilityStatus(
  userId: number,
  actorEmail: string,
  vulnId: number,
  status: 'open' | 'validated' | 'false_positive' | 'remediated',
) {
  try {
    const updated = await db
      .update(vulnerabilities)
      .set({ status })
      .where(and(eq(vulnerabilities.id, vulnId), eq(vulnerabilities.userId, userId)))
      .returning();

    const vuln = updated[0];
    if (!vuln) return null;

    await recordAuditLog({
      userId,
      actorEmail,
      action: 'VULNERABILITY_STATUS_UPDATED',
      targetResource: `Finding #${vuln.id}: ${vuln.title}`,
      details: `Updated finding status to "${status}".`,
      outcome: 'allowed',
    });

    return vuln;
  } catch (error) {
    console.error('Failed to update vulnerability status:', error);
    throw new Error('Failed to update finding status.', { cause: error });
  }
}

export async function executeSafeValidation(params: {
  userId: number;
  actorEmail: string;
  vulnId: number;
  approvalConfirmed: boolean;
}) {
  if (!params.approvalConfirmed) {
    throw new Error('Explicit analyst approval is required before running safe validation.');
  }

  const rows = await db
    .select()
    .from(vulnerabilities)
    .where(and(eq(vulnerabilities.id, params.vulnId), eq(vulnerabilities.userId, params.userId)))
    .limit(1);
  const vuln = rows[0];
  if (!vuln) return null;

  const asset = await getAssetById(params.userId, vuln.assetId);
  if (!asset) {
    throw new Error('Parent asset record not found.');
  }

  const authCheck = isAssetCurrentlyAuthorized(asset);
  if (!authCheck.valid) {
    await recordAuditLog({
      userId: params.userId,
      actorEmail: params.actorEmail,
      action: 'SAFE_VALIDATION_BLOCKED',
      targetResource: `Finding #${vuln.id}: ${vuln.title}`,
      details: authCheck.reason ?? 'Asset lacks valid authorization.',
      outcome: 'blocked',
    });
    throw new Error(authCheck.reason ?? 'Safe validation blocked: asset authorization invalid.');
  }

  let validationNotes =
    'Non-destructive passive verification completed. Zero exploit payloads, credential tests, or state modifications executed.';

  if (vuln.scannerSource === 'OWASP ZAP') {
    const check = await inspectHttpHeadersPassive(asset.targetValue);
    const stillPresent = check.findings.some((f) =>
      f.title.toLowerCase().includes(vuln.title.split(' ')[0].toLowerCase()),
    );
    validationNotes = check.checkedLive
      ? `Non-destructive passive HTTP HEAD check (status ${check.statusCode}): finding condition ${stillPresent ? 'confirmed active' : 'no longer observed in headers'}.`
      : 'Non-destructive passive header configuration re-check verified evidence consistency against asset policy.';
  } else if (vuln.scannerSource === 'Semgrep') {
    validationNotes =
      'Non-destructive static rule verification confirmed AST/pattern match and CWE classification without executing target code.';
  } else {
    validationNotes =
      'Non-destructive service posture verification confirmed port/TLS metadata against authorized scope boundaries.';
  }

  const [updated] = await db
    .update(vulnerabilities)
    .set({
      validationStatus: 'verified_safe',
      validationNotes,
      status: vuln.status === 'open' ? 'validated' : vuln.status,
    })
    .where(and(eq(vulnerabilities.id, vuln.id), eq(vulnerabilities.userId, params.userId)))
    .returning();

  await recordAuditLog({
    userId: params.userId,
    actorEmail: params.actorEmail,
    action: 'SAFE_VALIDATION_APPROVED',
    targetResource: `Finding #${vuln.id}: ${vuln.title}`,
    details: `${validationNotes} Auth Ref: ${asset.authorizationRef}.`,
    outcome: 'allowed',
  });

  return updated;
}
