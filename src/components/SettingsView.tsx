import { useState } from 'react';
import { ShieldCheck, UserCheck } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AuditLogRecord, UserProfile } from '../types/cybersecos.ts';
import { StatusText } from './SeverityLabel.tsx';

interface SettingsViewProps {
  user: UserProfile;
  auditLogs: AuditLogRecord[];
  onRefresh: () => Promise<void>;
  onSeedDemo: () => Promise<void>;
  onError: (msg: string) => void;
  onSuccess: (msg: string) => void;
}

export function SettingsView({
  user,
  auditLogs,
  onRefresh,
  onSeedDemo,
  onError,
  onSuccess,
}: SettingsViewProps) {
  const [role, setRole] = useState(user.role);
  const [savingRole, setSavingRole] = useState(false);

  const handleSaveRole = async () => {
    setSavingRole(true);
    try {
      const res = await authFetch('/api/me/role', {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Role update failed');
      await onRefresh();
      onSuccess(`Updated operator role to ${role.replace('_', ' ')}.`);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update role.');
    } finally {
      setSavingRole(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Settings, Roles &amp; Audit Logs</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Manage operator RBAC permissions, review safety enforcement policies, and inspect immutable activity logs.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-6 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <UserCheck className="w-4 h-4 text-cyan-400" />
            Operator Account &amp; RBAC Role
          </div>
          <div className="text-xs space-y-2 text-slate-300">
            <div>
              <span className="text-slate-400">Operator:</span> {user.displayName} ({user.email})
            </div>
            <div>
              <span className="text-slate-400">Auth UID:</span>{' '}
              <span className="font-mono text-slate-400">{user.uid}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <select
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="px-3 py-2 text-xs bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
            >
              <option value="admin">Admin (Full Governance)</option>
              <option value="lead_analyst">Lead Analyst (Scan + Approve Validation)</option>
              <option value="analyst">Analyst (Scan + Triage)</option>
              <option value="auditor">Auditor (Read-Only + Reports)</option>
            </select>
            <button
              type="button"
              disabled={savingRole || role === user.role}
              onClick={handleSaveRole}
              className="px-4 py-2 text-xs font-medium text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors cursor-pointer disabled:opacity-50"
            >
              {savingRole ? 'Saving...' : 'Update Role'}
            </button>
          </div>
        </div>

        <div className="lg:col-span-6 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            Safe Assessment &amp; Authorization Policy
          </div>
          <ul className="text-xs text-slate-400 space-y-1.5 leading-relaxed">
            <li>• Every target requires explicit written authorization and an active validity window.</li>
            <li>• Private/metadata IP ranges (RFC1918, 169.254.x.x, localhost) are SSRF-blocked.</li>
            <li>• Safe validation prohibits destructive payloads, credential theft, or persistence.</li>
          </ul>
          <div className="pt-2">
            <button
              type="button"
              onClick={onSeedDemo}
              className="px-3.5 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md cursor-pointer"
            >
              Restore Demo Dataset (If Empty)
            </button>
          </div>
        </div>
      </div>

      {/* Audit Logs Table */}
      <div className="rounded-lg bg-[#0E1729] border border-slate-800/90 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Security &amp; Authorization Audit Logs</h3>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {auditLogs.length} events
          </span>
        </div>
        {auditLogs.length === 0 ? (
          <div className="py-10 text-center text-sm text-slate-400">No audit events recorded.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0B1222] text-xs text-slate-400">
                  <th className="py-3 px-4 font-medium">Timestamp</th>
                  <th className="py-3 px-4 font-medium">Actor</th>
                  <th className="py-3 px-4 font-medium">Action</th>
                  <th className="py-3 px-4 font-medium">Target</th>
                  <th className="py-3 px-4 font-medium">Outcome</th>
                  <th className="py-3 px-4 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(log.createdAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-slate-300 whitespace-nowrap">{log.actorEmail}</td>
                    <td className="py-3 px-4 font-mono text-cyan-300 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-3 px-4 text-white max-w-[200px] truncate">
                      {log.targetResource}
                    </td>
                    <td className="py-3 px-4">
                      <StatusText status={log.outcome} />
                    </td>
                    <td className="py-3 px-4 text-slate-400 max-w-[320px] truncate">
                      {log.details}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
