export type NavTab =
  | 'overview'
  | 'assets'
  | 'scans'
  | 'vulnerabilities'
  | 'ai_analyst'
  | 'reports'
  | 'settings';

export interface UserProfile {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: 'admin' | 'lead_analyst' | 'analyst' | 'auditor' | string;
}

export interface AssetRecord {
  id: number;
  userId: number;
  name: string;
  assetType: 'domain' | 'ip_address' | 'application' | 'repository' | string;
  targetValue: string;
  environment: 'production' | 'staging' | 'development' | string;
  criticality: 'critical' | 'high' | 'medium' | 'low' | string;
  authorized: boolean;
  authorizationRef: string;
  authorizedBy: string;
  validFrom: string;
  validUntil: string;
  scopeInclude: string;
  scopeExclude: string;
  isDemo: boolean;
  createdAt: string;
}

export interface ScanRecord {
  id: number;
  userId: number;
  assetId: number;
  scannerEngine: 'nmap_discovery' | 'owasp_zap_passive' | 'semgrep_sast' | string;
  scanProfile: string;
  status: 'queued' | 'running' | 'completed' | 'blocked' | string;
  findingsCount: number;
  durationMs: number;
  summary: string;
  isDemo: boolean;
  startedAt: string;
  completedAt: string | null;
}

export interface AiAnalysisResult {
  plainLanguageSummary: string;
  riskPrioritization: string;
  priorityTier: string;
  falsePositiveLikelihood: 'Low' | 'Medium' | 'High' | string;
  falsePositiveReasoning: string;
  remediationSteps: string[];
  evidenceCitations: string[];
  analyzedAt: string;
}

export interface VulnerabilityRecord {
  id: number;
  userId: number;
  assetId: number;
  scanId: number | null;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string;
  cvssScore: string;
  cweId: string;
  scannerSource: 'Nmap' | 'OWASP ZAP' | 'Semgrep' | string;
  affectedComponent: string;
  evidence: string;
  remediation: string;
  status: 'open' | 'validated' | 'false_positive' | 'remediated' | string;
  validationStatus: 'not_validated' | 'verified_safe' | 'inconclusive' | string;
  validationNotes: string | null;
  aiAnalysisJson: string | null;
  isDemo: boolean;
  detectedAt: string;
}

export interface ReportRecord {
  id: number;
  userId: number;
  title: string;
  scopeSummary: string;
  executiveSummary: string;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  securityScore: number;
  createdAt: string;
}

export interface AuditLogRecord {
  id: number;
  userId: number;
  actorEmail: string;
  action: string;
  targetResource: string;
  details: string;
  outcome: 'allowed' | 'blocked' | string;
  createdAt: string;
}

export interface WorkspaceData {
  user: UserProfile;
  securityScore: number;
  assets: AssetRecord[];
  scans: ScanRecord[];
  vulnerabilities: VulnerabilityRecord[];
  reports: ReportRecord[];
  auditLogs: AuditLogRecord[];
}
