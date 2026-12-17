import { ArrowUpRight, ShieldCheck, Trash2 } from 'lucide-react';
import type { NavTab, WorkspaceData } from '../types/cybersecos.ts';
import { SeverityIndicator, StatusText } from './SeverityLabel.tsx';

interface OverviewViewProps {
  data: WorkspaceData;
  onNavigate: (tab: NavTab) => void;
  onClearDemo: () => Promise<void>;
  clearingDemo: boolean;
}

export function OverviewView({
  data,
  onNavigate,
  onClearDemo,
  clearingDemo,
}: OverviewViewProps) {
  const { securityScore, assets, scans, vulnerabilities, auditLogs } = data;

  const authorizedCount = assets.filter((a) => a.authorized).length;
  const openFindings = vulnerabilities.filter(
    (v) => v.status !== 'remediated' && v.status !== 'false_positive',
  );
  const criticalCount = openFindings.filter((v) => v.severity === 'critical').length;
  const highCount = openFindings.filter((v) => v.severity === 'high').length;
  const mediumCount = openFindings.filter((v) => v.severity === 'medium').length;
  const lowCount = openFindings.filter((v) => v.severity === 'low' || v.severity === 'info').length;
  const validatedCount = vulnerabilities.filter((v) => v.validationStatus === 'verified_safe').length;
  const hasDemo = assets.some((a) => a.isDemo) || vulnerabilities.some((v) => v.isDemo);

  const totalSeverityBase = Math.max(1, openFindings.length);
  const severityBars = [
    { label: 'Critical', count: criticalCount, barColor: 'bg-rose-500', textColor: 'text-rose-400' },
    { label: 'High', count: highCount, barColor: 'bg-amber-500', textColor: 'text-amber-400' },
    { label: 'Medium', count: mediumCount, barColor: 'bg-cyan-500', textColor: 'text-cyan-400' },
    { label: 'Low & Info', count: lowCount, barColor: 'bg-emerald-500', textColor: 'text-emerald-400' },
  ];

  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const scoreStrokeColor =
    securityScore >= 80 ? '#10B981' : securityScore >= 55 ? '#06B6D4' : '#F59E0B';
  const circumference = 2 * Math.PI * 44;
  const dashOffset = circumference - (securityScore / 100) * circumference;

  return (
    <div className="space-y-6">
      {hasDemo && (
        <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 rounded-lg bg-[#0E1729] border border-cyan-500/25">
          <div className="text-sm text-slate-300">
            <span className="font-medium text-cyan-300">Demo Assessment Data Active</span>
            <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
            <span className="text-slate-400">
              Sample targets and scanner outputs are clearly prefixed with [Demo]. Register your own authorized assets anytime.
            </span>
          </div>
          <button
            type="button"
            onClick={onClearDemo}
            disabled={clearingDemo}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800/80 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {clearingDemo ? 'Clearing...' : 'Clear Demo Data'}
          </button>
        </div>
      )}

      {/* Primary KPI & Posture Strip */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        <div className="lg:col-span-4 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 flex items-center gap-6">
          <div className="relative w-28 h-28 shrink-0 flex items-center justify-center">
            <svg className="w-28 h-28 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
              <circle
                cx="50"
                cy="50"
                r="44"
                stroke="#1E293B"
                strokeWidth="8"
                fill="none"
              />
              <circle
                cx="50"
                cy="50"
                r="44"
                stroke={scoreStrokeColor}
                strokeWidth="8"
                strokeLinecap="round"
                fill="none"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-bold font-mono tabular-nums text-white">
                {securityScore}
              </span>
              <span className="text-[11px] text-slate-400">/ 100</span>
            </div>
          </div>
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-white">Security Posture Score</h2>
            <p className="mt-1 text-xs text-slate-400 leading-relaxed">
              Computed from active open findings weighted by CVSS severity across authorized scope.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300 transition-colors cursor-pointer"
            >
              Generate Executive Report
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="lg:col-span-8 grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="p-5 rounded-lg bg-[#0E1729] border border-slate-800/90 flex flex-col justify-between">
            <span className="text-xs text-slate-400">Registered Assets</span>
            <div>
              <div className="text-3xl font-bold font-mono tabular-nums text-white">
                {assets.length}
              </div>
              <div className="mt-1 text-xs text-emerald-400 tabular-nums">
                {authorizedCount} Authorized
              </div>
            </div>
          </div>

          <div className="p-5 rounded-lg bg-[#0E1729] border border-slate-800/90 flex flex-col justify-between">
            <span className="text-xs text-slate-400">Active Findings</span>
            <div>
              <div className="text-3xl font-bold font-mono tabular-nums text-white">
                {openFindings.length}
              </div>
              <div className="mt-1 text-xs text-slate-400 tabular-nums">
                {vulnerabilities.length} total recorded
              </div>
            </div>
          </div>

          <div className="p-5 rounded-lg bg-[#0E1729] border border-slate-800/90 flex flex-col justify-between">
            <span className="text-xs text-slate-400">Critical &amp; High</span>
            <div>
              <div className="text-3xl font-bold font-mono tabular-nums text-amber-400">
                {criticalCount + highCount}
              </div>
              <div className="mt-1 text-xs text-rose-400 tabular-nums">
                {criticalCount} Critical · {highCount} High
              </div>
            </div>
          </div>

          <div className="p-5 rounded-lg bg-[#0E1729] border border-slate-800/90 flex flex-col justify-between">
            <span className="text-xs text-slate-400">Safe Validated</span>
            <div>
              <div className="text-3xl font-bold font-mono tabular-nums text-cyan-400">
                {validatedCount}
              </div>
              <div className="mt-1 text-xs text-slate-400">Non-destructive checks</div>
            </div>
          </div>
        </div>
      </div>

      {/* Vulnerabilities by Severity + Recent Scans */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90">
          <div className="flex items-center justify-between mb-5">
            <h3 className="text-sm font-semibold text-white">Open Vulnerabilities by Severity</h3>
            <button
              type="button"
              onClick={() => onNavigate('vulnerabilities')}
              className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              View All
            </button>
          </div>
          <div className="space-y-4">
            {severityBars.map((item) => {
              const pct = Math.round((item.count / totalSeverityBase) * 100);
              return (
                <div key={item.label}>
                  <div className="flex items-center justify-between text-xs mb-1.5">
                    <span className={`font-medium ${item.textColor}`}>{item.label}</span>
                    <span className="font-mono tabular-nums text-slate-300">
                      {item.count} ({openFindings.length === 0 ? 0 : pct}%)
                    </span>
                  </div>
                  <div className="h-2 w-full rounded bg-slate-800/90 overflow-hidden">
                    <div
                      className={`h-full rounded ${item.barColor}`}
                      style={{ width: `${openFindings.length === 0 ? 0 : pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
          <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
              Authorization gate active
            </span>
            <span className="tabular-nums">{scans.length} total scans</span>
          </div>
        </div>

        <div className="lg:col-span-7 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Recent Authorized Scans</h3>
            <button
              type="button"
              onClick={() => onNavigate('scans')}
              className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              Run Scan
            </button>
          </div>
          {scans.length === 0 ? (
            <div className="py-10 text-center text-sm text-slate-400">
              No scans executed yet. Select an authorized asset in Scans to begin.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-xs text-slate-400">
                    <th className="py-2.5 pr-4 font-medium">Target Asset</th>
                    <th className="py-2.5 pr-4 font-medium">Profile</th>
                    <th className="py-2.5 pr-4 font-medium">Status</th>
                    <th className="py-2.5 text-right font-medium">Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {scans.slice(0, 5).map((scan) => {
                    const asset = assetMap.get(scan.assetId);
                    return (
                      <tr key={scan.id} className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 pr-4 font-medium text-slate-200 max-w-[200px] truncate">
                          {asset?.name ?? `Asset #${scan.assetId}`}
                        </td>
                        <td className="py-3 pr-4 text-slate-400 max-w-[220px] truncate">
                          {scan.scanProfile}
                        </td>
                        <td className="py-3 pr-4">
                          <StatusText status={scan.status} />
                        </td>
                        <td className="py-3 text-right font-mono tabular-nums text-slate-200">
                          {scan.findingsCount}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Priority Findings & Activity History */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Priority Findings Queue</h3>
            <button
              type="button"
              onClick={() => onNavigate('ai_analyst')}
              className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              Open AI Analyst
            </button>
          </div>
          {vulnerabilities.length === 0 ? (
            <div className="py-8 text-center text-sm text-slate-400">
              No findings detected yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-xs text-slate-400">
                    <th className="py-2.5 pr-4 font-medium">Severity</th>
                    <th className="py-2.5 pr-4 font-medium">Finding</th>
                    <th className="py-2.5 pr-4 font-medium">Source</th>
                    <th className="py-2.5 text-right font-medium">CVSS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {vulnerabilities.slice(0, 5).map((vuln) => (
                    <tr key={vuln.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 pr-4">
                        <SeverityIndicator severity={vuln.severity} />
                      </td>
                      <td className="py-3 pr-4 font-medium text-slate-200 max-w-[260px] truncate">
                        {vuln.title}
                      </td>
                      <td className="py-3 pr-4 text-slate-400 whitespace-nowrap">
                        {vuln.scannerSource}
                      </td>
                      <td className="py-3 text-right font-mono tabular-nums text-slate-300">
                        {vuln.cvssScore}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Activity History</h3>
            <button
              type="button"
              onClick={() => onNavigate('settings')}
              className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              Audit Logs
            </button>
          </div>
          {auditLogs.length === 0 ? (
            <div className="py-8 text-center text-sm text-slate-400">No recorded events.</div>
          ) : (
            <div className="divide-y divide-slate-800/60">
              {auditLogs.slice(0, 5).map((log) => (
                <div key={log.id} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-slate-200 truncate">
                      {log.action.replace(/_/g, ' ')}
                    </div>
                    <div className="text-xs text-slate-400 truncate mt-0.5">
                      {log.targetResource}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <StatusText status={log.outcome} />
                    <div className="text-[11px] font-mono tabular-nums text-slate-500 mt-0.5">
                      {new Date(log.createdAt).toLocaleTimeString([], {
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
