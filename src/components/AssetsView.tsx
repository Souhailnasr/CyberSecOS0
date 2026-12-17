import { useState } from 'react';
import { Lock, Plus, ShieldCheck, Trash2, X } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AssetRecord } from '../types/cybersecos.ts';

interface AssetsViewProps {
  assets: AssetRecord[];
  userEmail: string;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

export function AssetsView({ assets, userEmail, onRefresh, onError }: AssetsViewProps) {
  const [showForm, setShowForm] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [selectedAsset, setSelectedAsset] = useState<AssetRecord | null>(null);

  const today = new Date().toISOString().slice(0, 10);
  const defaultUntil = new Date(Date.now() + 90 * 86400 * 1000).toISOString().slice(0, 10);

  const [form, setForm] = useState({
    name: '',
    assetType: 'application',
    targetValue: '',
    environment: 'staging',
    criticality: 'high',
    authorized: true,
    authorizationRef: `AUTH-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
    authorizedBy: userEmail,
    validFrom: today,
    validUntil: defaultUntil,
    scopeInclude: 'HTTPS 443, non-destructive header and posture checks',
    scopeExclude: 'DoS, credential stuffing, destructive payloads',
  });

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const res = await authFetch('/api/assets', {
        method: 'POST',
        body: JSON.stringify(form),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to register asset');
      setShowForm(false);
      setForm({
        ...form,
        name: '',
        targetValue: '',
        authorizationRef: `AUTH-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
      });
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to register asset.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleAuth = async (asset: AssetRecord) => {
    setBusyId(asset.id);
    try {
      const res = await authFetch(`/api/assets/${asset.id}/authorization`, {
        method: 'PATCH',
        body: JSON.stringify({ authorized: !asset.authorized }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to update authorization');
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to update authorization.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (asset: AssetRecord) => {
    setBusyId(asset.id);
    try {
      const res = await authFetch(`/api/assets/${asset.id}`, { method: 'DELETE' });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to delete asset');
      if (selectedAsset?.id === asset.id) setSelectedAsset(null);
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Failed to delete asset.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Authorized Asset &amp; Scope Registry</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            All scanning and validation checks are strictly blocked unless an active authorization record and testing window exist.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowForm((v) => !v)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          {showForm ? <X className="w-4 h-4" /> : <Plus className="w-4 h-4" />}
          {showForm ? 'Close Form' : 'Register Asset'}
        </button>
      </div>

      {showForm && (
        <form
          onSubmit={handleCreate}
          className="p-6 rounded-lg bg-[#0E1729] border border-slate-800 space-y-4"
        >
          <div className="text-sm font-semibold text-white">
            Register Target &amp; Authorization Record
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Asset Name</label>
              <input
                required
                type="text"
                placeholder="e.g. Customer API Staging"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Asset Type</label>
              <select
                value={form.assetType}
                onChange={(e) => setForm({ ...form, assetType: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              >
                <option value="application">Web Application / URL</option>
                <option value="domain">Domain</option>
                <option value="ip_address">IP Address</option>
                <option value="repository">Source Repository</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Target Host / URL / CIDR</label>
              <input
                required
                type="text"
                placeholder="e.g. https://example.com or 203.0.113.10"
                value={form.targetValue}
                onChange={(e) => setForm({ ...form, targetValue: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Environment</label>
              <select
                value={form.environment}
                onChange={(e) => setForm({ ...form, environment: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              >
                <option value="staging">Staging</option>
                <option value="development">Development</option>
                <option value="production">Production</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Criticality</label>
              <select
                value={form.criticality}
                onChange={(e) => setForm({ ...form, criticality: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Authorization Reference</label>
              <input
                required
                type="text"
                value={form.authorizationRef}
                onChange={(e) => setForm({ ...form, authorizationRef: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Authorized By</label>
              <input
                required
                type="text"
                value={form.authorizedBy}
                onChange={(e) => setForm({ ...form, authorizedBy: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Valid From</label>
              <input
                required
                type="date"
                value={form.validFrom}
                onChange={(e) => setForm({ ...form, validFrom: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Valid Until</label>
              <input
                required
                type="date"
                value={form.validUntil}
                onChange={(e) => setForm({ ...form, validUntil: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Included Scope</label>
              <input
                required
                type="text"
                value={form.scopeInclude}
                onChange={(e) => setForm({ ...form, scopeInclude: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Explicit Exclusions</label>
              <input
                required
                type="text"
                value={form.scopeExclude}
                onChange={(e) => setForm({ ...form, scopeExclude: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-slate-800">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={form.authorized}
                onChange={(e) => setForm({ ...form, authorized: e.target.checked })}
                className="rounded border-slate-600 bg-slate-900 text-cyan-400 focus:ring-cyan-500"
              />
              Confirm written testing authorization is on file for this target
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setShowForm(false)}
                className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 rounded-md cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-4 py-2 text-xs font-medium text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors cursor-pointer disabled:opacity-50"
              >
                {submitting ? 'Saving...' : 'Save Asset'}
              </button>
            </div>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className={`${selectedAsset ? 'lg:col-span-8' : 'lg:col-span-12'} rounded-lg bg-[#0E1729] border border-slate-800/90 overflow-hidden`}>
          {assets.length === 0 ? (
            <div className="py-14 px-6 text-center">
              <p className="text-sm text-slate-300 font-medium">No assets registered yet</p>
              <p className="text-xs text-slate-400 mt-1">
                Register an authorized domain, IP address, web application, or source repository to begin security assessments.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0B1222] text-xs text-slate-400">
                    <th className="py-3 px-4 font-medium">Asset</th>
                    <th className="py-3 px-4 font-medium">Target</th>
                    <th className="py-3 px-4 font-medium">Environment</th>
                    <th className="py-3 px-4 font-medium">Authorization</th>
                    <th className="py-3 px-4 font-medium">Window</th>
                    <th className="py-3 px-4 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-xs">
                  {assets.map((asset) => (
                    <tr
                      key={asset.id}
                      onClick={() => setSelectedAsset(asset)}
                      className={`hover:bg-slate-800/35 transition-colors cursor-pointer ${
                        selectedAsset?.id === asset.id ? 'bg-slate-800/45' : ''
                      }`}
                    >
                      <td className="py-3 px-4">
                        <div className="font-medium text-white">{asset.name}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5 capitalize">
                          {asset.assetType.replace('_', ' ')} · {asset.criticality} criticality
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-300 max-w-[210px] truncate">
                        {asset.targetValue}
                      </td>
                      <td className="py-3 px-4 text-slate-300 capitalize">{asset.environment}</td>
                      <td className="py-3 px-4">
                        {asset.authorized ? (
                          <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium whitespace-nowrap">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            Authorized
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-rose-400 font-medium whitespace-nowrap">
                            <Lock className="w-3.5 h-3.5" />
                            Locked
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                        {asset.validUntil}
                      </td>
                      <td
                        className="py-3 px-4 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          disabled={busyId === asset.id}
                          onClick={() => handleToggleAuth(asset)}
                          className="px-2.5 py-1 text-xs font-medium text-cyan-300 hover:text-cyan-200 bg-slate-800 hover:bg-slate-700 rounded mr-2 cursor-pointer disabled:opacity-50"
                        >
                          {asset.authorized ? 'Revoke' : 'Authorize'}
                        </button>
                        <button
                          type="button"
                          disabled={busyId === asset.id}
                          onClick={() => handleDelete(asset)}
                          aria-label={`Delete ${asset.name}`}
                          className="p-1.5 text-slate-400 hover:text-rose-400 transition-colors cursor-pointer disabled:opacity-50"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {selectedAsset && (
          <div className="lg:col-span-4 p-5 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-white">{selectedAsset.name}</h3>
                <div className="text-xs font-mono text-cyan-400 mt-0.5 break-all">
                  {selectedAsset.targetValue}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAsset(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 pt-3 border-t border-slate-800 text-xs">
              <div>
                <div className="text-slate-400">Authorization Reference</div>
                <div className="font-mono text-slate-200 mt-0.5">{selectedAsset.authorizationRef}</div>
              </div>
              <div>
                <div className="text-slate-400">Authorized By</div>
                <div className="text-slate-200 mt-0.5">{selectedAsset.authorizedBy}</div>
              </div>
              <div>
                <div className="text-slate-400">Authorized Testing Window</div>
                <div className="font-mono tabular-nums text-slate-200 mt-0.5">
                  {selectedAsset.validFrom} to {selectedAsset.validUntil}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Included Testing Scope</div>
                <div className="text-slate-200 mt-0.5">{selectedAsset.scopeInclude}</div>
              </div>
              <div>
                <div className="text-slate-400">Explicit Exclusions</div>
                <div className="text-rose-300 mt-0.5">{selectedAsset.scopeExclude}</div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
