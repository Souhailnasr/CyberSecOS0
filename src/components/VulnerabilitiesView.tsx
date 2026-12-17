import { useMemo, useState } from 'react';
import { Bot, CheckCircle2, Search, ShieldCheck, X } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AssetRecord, VulnerabilityRecord } from '../types/cybersecos.ts';
import { SeverityIndicator, StatusText } from './SeverityLabel.tsx';

interface VulnerabilitiesViewProps {
  vulnerabilities: VulnerabilityRecord[];
  assets: AssetRecord[];
  onRefresh: () => Promise<void>;
  onOpenAiAnalyst: (vulnId: number) => void;
  onError: (msg: string) => void;
  onSuccess: (msg: string) => void;
}

export function VulnerabilitiesView({
  vulnerabilities,
  assets,
  onRefresh,
  onOpenAiAnalyst,
  onError,
  onSuccess,
}: VulnerabilitiesViewProps) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [selectedVuln, setSelectedVuln] = useState<VulnerabilityRecord | null>(
    vulnerabilities[0] ?? null,
  );
  const [validationTarget, setValidationTarget] = useState<VulnerabilityRecord | null>(null);
  const [approvalChecked, setApprovalChecked] = useState(false);
  const [busy, setBusy] = useState(false);

  const assetMap = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);

  const filtered = useMemo(() => {
    return vulnerabilities.filter((v) => {
      if (severityFilter !== 'all' && v.severity !== severityFilter) return false;
      if (statusFilter !== 'all' && v.status !== statusFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        const assetName = assetMap.get(v.assetId)?.name.toLowerCase() ?? '';
        return (
          v.title.toLowerCase().includes(q) ||
          v.cweId.toLowerCase().includes(q) ||
          v.affectedComponent.toLowerCase().includes(q) ||
          assetName.includes(q)
        );
      }
      return true;
    });
  }, [vulnerabilities, severityFilter, statusFilter, search, assetMap]);

  const activeVuln =
    vulnerabilities.find((v) => v.id === selectedVuln?.id) ?? filtered[0] ?? null;

  const handleStatusChange = async (vulnId: number, status: string) => {
    setBusy(true);
    try {
      const res = await authFetch(`/api/vulnerabilities/${vulnId}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to update finding status');
      await onRefresh();
      onSuccess(`Finding #${vulnId} updated to ${status.replace('_', ' ')}.`);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Status update failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSafeValidate = async () => {
    if (!validationTarget || !approvalChecked) return;
    setBusy(true);
    try {
      const res = await authFetch(`/api/vulnerabilities/${validationTarget.id}/validate`, {
        method: 'POST',
        body: JSON.stringify({ approvalConfirmed: true }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Safe validation failed');
      setValidationTarget(null);
      setApprovalChecked(false);
      await onRefresh();
      onSuccess(`Safe non-destructive validation completed for Finding #${validationTarget.id}.`);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Safe validation blocked or failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Normalized Vulnerability Findings</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Consolidated Nmap, OWASP ZAP, and Semgrep findings with approval-gated non-destructive validation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search CWE, component, title..."
              className="pl-8 pr-3 py-1.5 text-xs bg-[#0E1729] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400 w-56"
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-1.5 text-xs bg-[#0E1729] border border-slate-700 rounded-md text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-1.5 text-xs bg-[#0E1729] border border-slate-700 rounded-md text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="validated">Validated</option>
            <option value="remediated">Remediated</option>
            <option value="false_positive">False Positive</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-7 rounded-lg bg-[#0E1729] border border-slate-800/90 overflow-hidden">
          {filtered.length === 0 ? (
            <div className="py-12 text-center text-sm text-slate-400">
              No findings match the current filters.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0B1222] text-xs text-slate-400">
                    <th className="py-3 px-4 font-medium">Severity</th>
                    <th className="py-3 px-4 font-medium">Finding &amp; Asset</th>
                    <th className="py-3 px-4 font-medium">Source</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 text-right font-medium">CVSS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {filtered.map((vuln) => {
                    const asset = assetMap.get(vuln.assetId);
                    const isActive = activeVuln?.id === vuln.id;
                    return (
                      <tr
                        key={vuln.id}
                        onClick={() => setSelectedVuln(vuln)}
                        className={`cursor-pointer transition-colors ${
                          isActive ? 'bg-cyan-500/10' : 'hover:bg-slate-800/35'
                        }`}
                      >
                        <td className="py-3 px-4">
                          <SeverityIndicator severity={vuln.severity} />
                        </td>
                        <td className="py-3 px-4">
                          <div className="font-medium text-white line-clamp-1">{vuln.title}</div>
                          <div className="text-[11px] text-slate-400 mt-0.5 font-mono">
                            {vuln.cweId} · {asset?.name ?? `Asset #${vuln.assetId}`}
                          </div>
                        </td>
                        <td className="py-3 px-4 text-slate-300 whitespace-nowrap">
                          {vuln.scannerSource}
                        </td>
                        <td className="py-3 px-4">
                          <StatusText status={vuln.status} />
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                          {vuln.cvssScore}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-5">
          {!activeVuln ? (
            <div className="py-10 text-center text-sm text-slate-400">
              Select a finding to inspect evidence, remediation, and safe validation controls.
            </div>
          ) : (
            <>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
                  <span className="font-mono">
                    Finding #{activeVuln.id} · {activeVuln.cweId} · CVSS {activeVuln.cvssScore}
                  </span>
                  <SeverityIndicator severity={activeVuln.severity} />
                </div>
                <h3 className="text-base font-semibold text-white">{activeVuln.title}</h3>
                <div className="text-xs font-mono text-cyan-400 break-all">
                  {activeVuln.affectedComponent}
                </div>
              </div>

              <div className="space-y-3 pt-3 border-t border-slate-800 text-xs">
                <div>
                  <div className="text-slate-400 font-medium mb-1">Scanner Evidence</div>
                  <div className="p-3 rounded bg-[#070D1A] border border-slate-800 font-mono text-slate-200 leading-relaxed break-words">
                    {activeVuln.evidence}
                  </div>
                </div>

                <div>
                  <div className="text-slate-400 font-medium mb-1">Recommended Remediation</div>
                  <p className="text-slate-300 leading-relaxed">{activeVuln.remediation}</p>
                </div>

                <div className="flex items-center justify-between pt-2">
                  <div>
                    <div className="text-slate-400">Safe Validation State</div>
                    <div className="mt-0.5">
                      <StatusText status={activeVuln.validationStatus} />
                    </div>
                  </div>
                  <div>
                    <label className="sr-only" htmlFor="finding-status">
                      Finding Status
                    </label>
                    <select
                      id="finding-status"
                      disabled={busy}
                      value={activeVuln.status}
                      onChange={(e) => handleStatusChange(activeVuln.id, e.target.value)}
                      className="px-3 py-1.5 text-xs bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
                    >
                      <option value="open">Status: Open</option>
                      <option value="validated">Status: Validated</option>
                      <option value="remediated">Status: Remediated</option>
                      <option value="false_positive">Status: False Positive</option>
                    </select>
                  </div>
                </div>

                {activeVuln.validationNotes && (
                  <div className="p-3 rounded bg-emerald-500/5 border border-emerald-500/20 text-emerald-300 text-xs leading-relaxed">
                    <div className="font-medium inline-flex items-center gap-1.5 mb-1">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Validation Record
                    </div>
                    <div>{activeVuln.validationNotes}</div>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => {
                    setApprovalChecked(false);
                    setValidationTarget(activeVuln);
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Run Safe Validation
                </button>
                <button
                  type="button"
                  onClick={() => onOpenAiAnalyst(activeVuln.id)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-cyan-300 hover:text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Bot className="w-3.5 h-3.5" />
                  Analyze with AI
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Safe Validation Explicit Approval Modal */}
      {validationTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 flex items-center justify-center p-4">
          <div className="w-full max-w-lg p-6 rounded-lg bg-[#0E1729] border border-slate-700 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white">
                  Approve Non-Destructive Validation
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Finding #{validationTarget.id}: {validationTarget.title}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setValidationTarget(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-3.5 rounded bg-[#070D1A] border border-slate-800 text-xs text-slate-300 space-y-1.5 leading-relaxed">
              <div>Safe Validation Safeguards:</div>
              <div className="text-slate-400">
                1. Executes passive, read-only verification checks only.
              </div>
              <div className="text-slate-400">
                2. Zero destructive payloads, credential testing, or persistence attempts.
              </div>
              <div className="text-slate-400">
                3. Verifies active asset authorization and logs this approval in immutable audit logs.
              </div>
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={approvalChecked}
                onChange={(e) => setApprovalChecked(e.target.checked)}
                className="mt-0.5 rounded border-slate-600 bg-slate-900 text-emerald-400"
              />
              <span>
                I explicitly approve running this non-destructive validation check against the authorized target.
              </span>
            </label>

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setValidationTarget(null)}
                className="px-4 py-2 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 rounded-md cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!approvalChecked || busy}
                onClick={handleSafeValidate}
                className="px-4 py-2 text-xs font-medium text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md cursor-pointer disabled:opacity-40"
              >
                {busy ? 'Validating...' : 'Confirm & Validate'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
