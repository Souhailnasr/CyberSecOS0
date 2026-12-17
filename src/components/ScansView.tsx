import { useState } from 'react';
import { Lock, Play, ShieldCheck } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AssetRecord, ScanRecord } from '../types/cybersecos.ts';
import { StatusText } from './SeverityLabel.tsx';

interface ScansViewProps {
  assets: AssetRecord[];
  scans: ScanRecord[];
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
  onSuccess: (msg: string) => void;
}

const SAMPLE_SAST_CODE = `// Authorized Billing Handler Review
import crypto from 'crypto';

export async function getInvoice(db: any, accountId: string) {
  const checksum = crypto.createHash('md5').update(accountId).digest('hex');
  const webhookSecret = "whsec_live_example_9981726354";
  return db.query(\`SELECT * FROM invoices WHERE account_id = '\${accountId}' AND hash = '\${checksum}'\`);
}`;

export function ScansView({
  assets,
  scans,
  onRefresh,
  onError,
  onSuccess,
}: ScansViewProps) {
  const [selectedAssetId, setSelectedAssetId] = useState<number>(
    assets.find((a) => a.authorized)?.id ?? assets[0]?.id ?? 0,
  );
  const [engine, setEngine] = useState<'owasp_zap_passive' | 'nmap_discovery' | 'semgrep_sast'>(
    'owasp_zap_passive',
  );
  const [sourceCode, setSourceCode] = useState(SAMPLE_SAST_CODE);
  const [sourceFileLabel, setSourceFileLabel] = useState('src/handlers/invoices.ts');
  const [running, setRunning] = useState(false);

  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const selectedAsset = assetMap.get(selectedAssetId);

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedAssetId) {
      onError('Please select a target asset first.');
      return;
    }
    setRunning(true);
    try {
      const res = await authFetch('/api/scans', {
        method: 'POST',
        body: JSON.stringify({
          assetId: selectedAssetId,
          scannerEngine: engine,
          sourceCode: engine === 'semgrep_sast' ? sourceCode : undefined,
          sourceFileLabel: engine === 'semgrep_sast' ? sourceFileLabel : undefined,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        await onRefresh(); // Refresh to show blocked audit/scan entry
        throw new Error(json.error || 'Scan execution failed.');
      }
      onSuccess(
        `Completed ${json.scan.scanProfile} and normalized ${json.findings.length} finding(s).`,
      );
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Scan execution failed.');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Vulnerability Scanner Workbench</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Execute non-destructive Nmap service posture, OWASP ZAP passive HTTP header audits, or Semgrep static code analysis on authorized targets.
        </p>
      </div>

      <form
        onSubmit={handleRunScan}
        className="p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-5"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-2">
              Target Asset (Authorization Checked Server-Side)
            </label>
            <select
              value={selectedAssetId}
              onChange={(e) => setSelectedAssetId(Number(e.target.value))}
              className="w-full px-3 py-2.5 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
            >
              {assets.length === 0 && <option value={0}>No registered assets</option>}
              {assets.map((asset) => (
                <option key={asset.id} value={asset.id}>
                  {asset.name} ({asset.targetValue}) — {asset.authorized ? 'Authorized' : 'Unauthorized'}
                </option>
              ))}
            </select>
            {selectedAsset && (
              <div className="mt-2 flex items-center gap-2 text-xs">
                {selectedAsset.authorized ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-400">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Authorized ({selectedAsset.authorizationRef})
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-rose-400">
                    <Lock className="w-3.5 h-3.5" />
                    Unauthorized target — launching a scan will be blocked &amp; logged
                  </span>
                )}
              </div>
            )}
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-2">
              Scanner Engine &amp; Profile
            </label>
            <div className="grid grid-cols-3 gap-2">
              {[
                { id: 'owasp_zap_passive', label: 'OWASP ZAP' },
                { id: 'nmap_discovery', label: 'Nmap' },
                { id: 'semgrep_sast', label: 'Semgrep SAST' },
              ].map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() =>
                    setEngine(opt.id as 'owasp_zap_passive' | 'nmap_discovery' | 'semgrep_sast')
                  }
                  className={`px-3 py-2.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                    engine === opt.id
                      ? 'bg-cyan-500/15 border-cyan-400 text-cyan-300'
                      : 'bg-[#070D1A] border-slate-700 text-slate-300 hover:border-slate-500'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            <p className="mt-2 text-xs text-slate-400">
              {engine === 'owasp_zap_passive' &&
                'Passive HTTP header, HSTS, CSP, and TLS baseline audit (SSRF-guarded, read-only).'}
              {engine === 'nmap_discovery' &&
                'Non-destructive service & cipher posture assessment restricted to authorized scope.'}
              {engine === 'semgrep_sast' &&
                'Static source-code pattern analysis for SQL interpolation, hardcoded secrets, unsafe sinks, and weak crypto.'}
            </p>
          </div>
        </div>

        {engine === 'semgrep_sast' && (
          <div className="space-y-3 pt-2 border-t border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <label className="text-xs font-medium text-slate-300">Source File Path</label>
                <input
                  type="text"
                  value={sourceFileLabel}
                  onChange={(e) => setSourceFileLabel(e.target.value)}
                  className="px-2.5 py-1 text-xs font-mono bg-[#070D1A] border border-slate-700 rounded text-slate-200 focus:outline-none focus:border-cyan-400"
                />
              </div>
              <button
                type="button"
                onClick={() => setSourceCode(SAMPLE_SAST_CODE)}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                Load Sample Snippet
              </button>
            </div>
            <textarea
              rows={7}
              value={sourceCode}
              onChange={(e) => setSourceCode(e.target.value)}
              placeholder="Paste TypeScript, JavaScript, or Python source snippet for static analysis..."
              className="w-full p-3 text-xs font-mono bg-[#070D1A] border border-slate-700 rounded-md text-slate-200 focus:outline-none focus:border-cyan-400"
            />
          </div>
        )}

        <div className="flex items-center justify-between pt-2 border-t border-slate-800">
          <span className="text-xs text-slate-400">
            Findings are automatically normalized to CWE &amp; CVSS format in PostgreSQL.
          </span>
          <button
            type="submit"
            disabled={running || assets.length === 0}
            className="inline-flex items-center gap-2 px-5 py-2 text-xs font-medium text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? 'Running Assessment...' : 'Launch Authorized Scan'}
          </button>
        </div>
      </form>

      {/* Scan History */}
      <div className="rounded-lg bg-[#0E1729] border border-slate-800/90 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Scan Execution History</h3>
          <span className="text-xs font-mono tabular-nums text-slate-400">{scans.length} runs</span>
        </div>
        {scans.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-400">
            No scans recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0B1222] text-xs text-slate-400">
                  <th className="py-3 px-4 font-medium">Target Asset</th>
                  <th className="py-3 px-4 font-medium">Scanner Profile</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium">Summary</th>
                  <th className="py-3 px-4 text-right font-medium">Duration</th>
                  <th className="py-3 px-4 text-right font-medium">Findings</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-xs">
                {scans.map((scan) => {
                  const asset = assetMap.get(scan.assetId);
                  return (
                    <tr key={scan.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-4 font-medium text-white whitespace-nowrap">
                        {asset?.name ?? `Asset #${scan.assetId}`}
                      </td>
                      <td className="py-3 px-4 text-slate-300 whitespace-nowrap">
                        {scan.scanProfile}
                      </td>
                      <td className="py-3 px-4">
                        <StatusText status={scan.status} />
                      </td>
                      <td className="py-3 px-4 text-slate-400 max-w-[340px] truncate">
                        {scan.summary}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                        {scan.durationMs}ms
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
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
  );
}
