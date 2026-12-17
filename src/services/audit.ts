import { desc, eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { auditLogs } from '../db/schema.ts';

export interface AuditEntryInput {
  userId: number;
  actorEmail: string;
  action: string;
  targetResource: string;
  details: string;
  outcome?: 'allowed' | 'blocked';
}

export async function recordAuditLog(entry: AuditEntryInput): Promise<void> {
  try {
    await db.insert(auditLogs).values({
      userId: entry.userId,
      actorEmail: entry.actorEmail,
      action: entry.action,
      targetResource: entry.targetResource,
      details: entry.details,
      outcome: entry.outcome ?? 'allowed',
    });
  } catch (error) {
    console.error('Audit log write failed:', error);
    throw new Error('Failed to record security audit event.', { cause: error });
  }
}

export async function listAuditLogs(userId: number, limit = 100) {
  try {
    return await db
      .select()
      .from(auditLogs)
      .where(eq(auditLogs.userId, userId))
      .orderBy(desc(auditLogs.createdAt))
      .limit(limit);
  } catch (error) {
    console.error('Audit log query failed:', error);
    throw new Error('Failed to retrieve audit logs.', { cause: error });
  }
}
