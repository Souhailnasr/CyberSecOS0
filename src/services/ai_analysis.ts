import { GoogleGenAI } from '@google/genai';
import { and, eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { assets, vulnerabilities } from '../db/schema.ts';
import { recordAuditLog } from './audit.ts';

function getAiClient(): GoogleGenAI {
  const apiKey = process.env['GEMINI_API_KEY'];
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured in environment secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

export interface AiFindingAnalysis {
  plainLanguageSummary: string;
  riskPrioritization: string;
  priorityTier: 'P0 - Immediate' | 'P1 - High' | 'P2 - Scheduled' | 'P3 - Advisory';
  falsePositiveLikelihood: 'Low' | 'Medium' | 'High';
  falsePositiveReasoning: string;
  remediationSteps: string[];
  evidenceCitations: string[];
  analyzedAt: string;
}

export async function analyzeFindingWithGemini(params: {
  userId: number;
  actorEmail: string;
  vulnId: number;
}): Promise<{ finding: typeof vulnerabilities.$inferSelect; analysis: AiFindingAnalysis }> {
  const rows = await db
    .select()
    .from(vulnerabilities)
    .where(and(eq(vulnerabilities.id, params.vulnId), eq(vulnerabilities.userId, params.userId)))
    .limit(1);

  const finding = rows[0];
  if (!finding) {
    throw new Error('Finding not found.');
  }

  const assetRows = await db
    .select()
    .from(assets)
    .where(and(eq(assets.id, finding.assetId), eq(assets.userId, params.userId)))
    .limit(1);
  const asset = assetRows[0];

  const ai = getAiClient();
  const prompt = [
    'Analyze the following authorized security scanner finding and produce a structured defensive security assessment.',
    'Every conclusion MUST explicitly cite the scanner evidence, CWE, or asset context provided below. Never suggest destructive exploits.',
    '',
    `Finding ID: #${finding.id}`,
    `Title: ${finding.title}`,
    `Severity: ${finding.severity} (CVSS ${finding.cvssScore}, ${finding.cweId})`,
    `Scanner Source: ${finding.scannerSource}`,
    `Affected Component: ${finding.affectedComponent}`,
    `Evidence: ${finding.evidence}`,
    `Baseline Remediation: ${finding.remediation}`,
    `Validation Status: ${finding.validationStatus}`,
    asset
      ? `Asset Context: ${asset.name} (${asset.targetValue}), Environment: ${asset.environment}, Criticality: ${asset.criticality}, Scope Include: ${asset.scopeInclude}`
      : 'Asset Context: Unknown',
  ].join('\n');

  const interaction = await ai.interactions.create({
    model: 'gemini-4-hydrogen',
    input: prompt,
    system_instruction:
      'You are CyberSecOS AI Security Analyst, a senior defensive cybersecurity engineer. Explain risks clearly, evaluate false positive probability conservatively based strictly on the provided evidence, provide actionable defensive remediation steps, and cite exact evidence strings.',
    store: false,
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'object',
        properties: {
          plainLanguageSummary: { type: 'string' },
          riskPrioritization: { type: 'string' },
          priorityTier: {
            type: 'string',
            enum: ['P0 - Immediate', 'P1 - High', 'P2 - Scheduled', 'P3 - Advisory'],
          },
          falsePositiveLikelihood: {
            type: 'string',
            enum: ['Low', 'Medium', 'High'],
          },
          falsePositiveReasoning: { type: 'string' },
          remediationSteps: {
            type: 'array',
            items: { type: 'string' },
          },
          evidenceCitations: {
            type: 'array',
            items: { type: 'string' },
          },
        },
        required: [
          'plainLanguageSummary',
          'riskPrioritization',
          'priorityTier',
          'falsePositiveLikelihood',
          'falsePositiveReasoning',
          'remediationSteps',
          'evidenceCitations',
        ],
      },
    },
  });

  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error('AI Security Analyst returned an empty response.');
  }

  const parsed = JSON.parse(rawText) as Omit<AiFindingAnalysis, 'analyzedAt'>;
  const analysis: AiFindingAnalysis = {
    ...parsed,
    analyzedAt: new Date().toISOString(),
  };

  const [updated] = await db
    .update(vulnerabilities)
    .set({ aiAnalysisJson: JSON.stringify(analysis) })
    .where(and(eq(vulnerabilities.id, finding.id), eq(vulnerabilities.userId, params.userId)))
    .returning();

  await recordAuditLog({
    userId: params.userId,
    actorEmail: params.actorEmail,
    action: 'AI_ANALYSIS_RUN',
    targetResource: `Finding #${finding.id}: ${finding.title}`,
    details: `AI Security Analyst assigned ${analysis.priorityTier} with ${analysis.falsePositiveLikelihood} false-positive likelihood.`,
    outcome: 'allowed',
  });

  return { finding: updated, analysis };
}

export async function askSecurityCopilot(params: {
  userId: number;
  actorEmail: string;
  question: string;
}) {
  const [userAssets, userFindings] = await Promise.all([
    db.select().from(assets).where(eq(assets.userId, params.userId)),
    db.select().from(vulnerabilities).where(eq(vulnerabilities.userId, params.userId)),
  ]);

  const assetMap = new Map(userAssets.map((a) => [a.id, a]));
  const contextLines = userFindings.slice(0, 30).map((f) => {
    const a = assetMap.get(f.assetId);
    return `- [Finding #${f.id}] ${f.severity.toUpperCase()} CVSS ${f.cvssScore} (${f.cweId}) via ${f.scannerSource} on ${a?.name ?? 'Asset'} (${a?.environment ?? 'unknown'}): "${f.title}" | Status: ${f.status} | Validation: ${f.validationStatus} | Evidence: ${f.evidence}`;
  });

  const ai = getAiClient();
  const interaction = await ai.interactions.create({
    model: 'gemini-4-hydrogen',
    input: [
      `Authorized Assets Count: ${userAssets.length}`,
      `Total Findings: ${userFindings.length}`,
      'Current Findings Inventory:',
      contextLines.length ? contextLines.join('\n') : '(No findings recorded yet)',
      '',
      `Analyst Question: ${params.question}`,
    ].join('\n'),
    system_instruction:
      'You are CyberSecOS AI Security Analyst. Answer the security engineer concisely using plain, direct language. Reference specific Finding IDs (#id), asset names, CWE IDs, and concrete evidence from the inventory. Never invent findings or propose offensive exploitation.',
    store: false,
  });

  const answer = interaction.output_text?.trim();
  if (!answer) {
    throw new Error('AI Analyst did not return an answer.');
  }

  await recordAuditLog({
    userId: params.userId,
    actorEmail: params.actorEmail,
    action: 'AI_COPILOT_QUERY',
    targetResource: 'Workspace Security Inventory',
    details: `Queried AI Analyst: "${params.question.slice(0, 100)}"`,
    outcome: 'allowed',
  });

  return { answer };
}

export async function generateExecutiveSummaryWithAi(params: {
  securityScore: number;
  assetsCount: number;
  findings: Array<{
    id: number;
    title: string;
    severity: string;
    cweId: string;
    status: string;
    evidence: string;
  }>;
}): Promise<string> {
  const ai = getAiClient();
  const topFindings = params.findings
    .slice(0, 15)
    .map((f) => `#${f.id} [${f.severity.toUpperCase()} / ${f.cweId}] ${f.title} (${f.status})`)
    .join('\n');

  const interaction = await ai.interactions.create({
    model: 'gemini-4-hydrogen',
    input: [
      `Overall Security Score: ${params.securityScore}/100`,
      `Authorized Assets Assessed: ${params.assetsCount}`,
      `Total Findings: ${params.findings.length}`,
      'Key Findings:',
      topFindings || 'None',
    ].join('\n'),
    system_instruction:
      'Write a concise, CISO-ready executive summary (2 short paragraphs, no markdown headers or bullet lists) summarizing current security posture, highest-priority risks referencing finding IDs, and strategic remediation priorities.',
    store: false,
  });

  return (
    interaction.output_text?.trim() ||
    `Security assessment covered ${params.assetsCount} authorized asset(s) with an overall posture score of ${params.securityScore}/100 across ${params.findings.length} recorded finding(s).`
  );
}
