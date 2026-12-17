import { and, desc, eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { assets } from '../db/schema.ts';
import { recordAuditLog } from './audit.ts';

export interface CreateAssetInput {
  name: string;
  assetType: 'domain' | 'ip_address' | 'application' | 'repository';
  targetValue: string;
  environment: 'production' | 'staging' | 'development';
  criticality: 'critical' | 'high' | 'medium' | 'low';
  authorized: boolean;
  authorizationRef: string;
  authorizedBy: string;
  validFrom: string;
  validUntil: string;
  scopeInclude: string;
  scopeExclude: string;
}

export function isAssetCurrentlyAuthorized(
  asset: { authorized: boolean; validFrom: string; validUntil: string },
  referenceDate = new Date().toISOString().slice(0, 10),
): { valid: boolean; reason?: string } {
  if (!asset.authorized) {
    return { valid: false, reason: 'Asset does not have active testing authorization.' };
  }
  if (asset.validFrom && referenceDate < asset.validFrom) {
    return { valid: false, reason: `Authorization window begins on ${asset.validFrom}.` };
  }
  if (asset.validUntil && referenceDate > asset.validUntil) {
    return { valid: false, reason: `Authorization expired on ${asset.validUntil}.` };
  }
  return { valid: true };
}

export async function listAssets(userId: number) {
  try {
    return await db
      .select()
      .from(assets)
      .where(eq(assets.userId, userId))
      .orderBy(desc(assets.createdAt));
  } catch (error) {
    console.error('Failed to list assets:', error);
    throw new Error('Failed to load authorized assets.', { cause: error });
  }
}

export async function getAssetById(userId: number, assetId: number) {
  try {
    const rows = await db
      .select()
      .from(assets)
      .where(and(eq(assets.id, assetId), eq(assets.userId, userId)))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    console.error('Failed to fetch asset:', error);
    throw new Error('Failed to load asset record.', { cause: error });
  }
}

export async function createAsset(userId: number, actorEmail: string, input: CreateAssetInput) {
  try {
    const inserted = await db
      .insert(assets)
      .values({
        userId,
        name: input.name.trim(),
        assetType: input.assetType,
        targetValue: input.targetValue.trim(),
        environment: input.environment,
        criticality: input.criticality,
        authorized: input.authorized,
        authorizationRef: input.authorizationRef.trim(),
        authorizedBy: input.authorizedBy.trim(),
        validFrom: input.validFrom,
        validUntil: input.validUntil,
        scopeInclude: input.scopeInclude.trim(),
        scopeExclude: input.scopeExclude.trim(),
        isDemo: false,
      })
      .returning();

    const asset = inserted[0];
    await recordAuditLog({
      userId,
      actorEmail,
      action: asset.authorized ? 'ASSET_AUTHORIZED' : 'ASSET_REGISTERED',
      targetResource: `${asset.name} (${asset.targetValue})`,
      details: `Registered ${asset.assetType} in ${asset.environment}; Ref: ${asset.authorizationRef}; Valid ${asset.validFrom} to ${asset.validUntil}.`,
      outcome: 'allowed',
    });

    return asset;
  } catch (error) {
    console.error('Failed to create asset:', error);
    throw new Error('Failed to register asset.', { cause: error });
  }
}

export async function updateAssetAuthorization(
  userId: number,
  actorEmail: string,
  assetId: number,
  patch: Partial<
    Pick<
      CreateAssetInput,
      'authorized' | 'authorizationRef' | 'validFrom' | 'validUntil' | 'scopeInclude' | 'scopeExclude'
    >
  >,
) {
  try {
    const existing = await getAssetById(userId, assetId);
    if (!existing) {
      return null;
    }

    const updated = await db
      .update(assets)
      .set({
        authorized: patch.authorized ?? existing.authorized,
        authorizationRef: patch.authorizationRef ?? existing.authorizationRef,
        validFrom: patch.validFrom ?? existing.validFrom,
        validUntil: patch.validUntil ?? existing.validUntil,
        scopeInclude: patch.scopeInclude ?? existing.scopeInclude,
        scopeExclude: patch.scopeExclude ?? existing.scopeExclude,
      })
      .where(and(eq(assets.id, assetId), eq(assets.userId, userId)))
      .returning();

    const asset = updated[0];
    await recordAuditLog({
      userId,
      actorEmail,
      action: asset.authorized ? 'AUTHORIZATION_UPDATED' : 'AUTHORIZATION_REVOKED',
      targetResource: `${asset.name} (${asset.targetValue})`,
      details: `Authorization status=${asset.authorized ? 'active' : 'revoked'}; Ref=${asset.authorizationRef}; Window=${asset.validFrom}..${asset.validUntil}.`,
      outcome: 'allowed',
    });

    return asset;
  } catch (error) {
    console.error('Failed to update asset authorization:', error);
    throw new Error('Failed to update asset authorization.', { cause: error });
  }
}

export async function deleteAsset(userId: number, actorEmail: string, assetId: number) {
  try {
    const existing = await getAssetById(userId, assetId);
    if (!existing) return false;

    await db.delete(assets).where(and(eq(assets.id, assetId), eq(assets.userId, userId)));
    await recordAuditLog({
      userId,
      actorEmail,
      action: 'ASSET_REMOVED',
      targetResource: `${existing.name} (${existing.targetValue})`,
      details: `Removed asset record and associated scan history.`,
      outcome: 'allowed',
    });
    return true;
  } catch (error) {
    console.error('Failed to delete asset:', error);
    throw new Error('Failed to remove asset.', { cause: error });
  }
}
