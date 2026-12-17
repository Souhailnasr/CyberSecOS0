import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

export function SeverityIndicator({ severity }: { severity: string }) {
  const norm = severity.toLowerCase();
  if (norm === 'critical') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
        <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
        Critical
      </span>
    );
  }
  if (norm === 'high') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        High
      </span>
    );
  }
  if (norm === 'medium') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        Medium
      </span>
    );
  }
  if (norm === 'low') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        Low
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
      <Info className="w-3.5 h-3.5 shrink-0" />
      Info
    </span>
  );
}

export function StatusText({ status }: { status: string }) {
  const map: Record<string, { label: string; color: string }> = {
    open: { label: 'Open', color: 'text-amber-300' },
    validated: { label: 'Validated', color: 'text-cyan-300' },
    remediated: { label: 'Remediated', color: 'text-emerald-400' },
    false_positive: { label: 'False Positive', color: 'text-slate-400' },
    completed: { label: 'Completed', color: 'text-emerald-400' },
    blocked: { label: 'Blocked', color: 'text-rose-400' },
    allowed: { label: 'Allowed', color: 'text-emerald-400' },
    verified_safe: { label: 'Verified Safe', color: 'text-emerald-400' },
    not_validated: { label: 'Pending Review', color: 'text-slate-400' },
  };
  const cfg = map[status] ?? { label: status, color: 'text-slate-300' };
  return <span className={`text-xs font-medium whitespace-nowrap ${cfg.color}`}>{cfg.label}</span>;
}
