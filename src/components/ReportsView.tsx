import { useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AssetRecord, ReportRecord, VulnerabilityRecord } from '../types/cybersecos.ts';
import { exportSecurityReportPdf } from '../utils/pdfReport.ts';

interface ReportsViewProps {
  reports: ReportRecord[];
  assets: AssetRecord[];
  vulnerabilities: VulnerabilityRecord[];
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
  onSuccess: (msg: string) => void;
}

export function ReportsView({
  reports,
  assets,
  vulnerabilities,
  onRefresh,
  onError,
  onSuccess,
}: ReportsViewProps) {
  const [title, setTitle] = useState(
    `Security Assessment Report — ${new Date().toISOString().slice(0, 10)}`,
  );
  const [useAiSummary, setUseAiSummary] = useState(true);
  const [generating, setGenerating] = useState(false);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    try {
      const res = await authFetch('/api/reports', {
        method: 'POST',
        body: JSON.stringify({ title, useAiSummary }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Report generation failed');
      await onRefresh();
      onSuccess(`Generated report "${json.report.title}". Ready for PDF download.`);
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Report generation failed.');
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Security Reports &amp; PDF Export</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Generate executive-ready and technical vulnerability assessment reports backed by live PostgreSQL snapshots.
        </p>
      </div>

      <form
        onSubmit={handleGenerate}
        className="p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-7">
            <label className="block text-xs text-slate-400 mb-1.5">Report Title</label>
            <input
              required
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full px-3 py-2 text-sm bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
            />
          </div>
          <div className="md:col-span-5 flex items-center justify-between gap-4">
            <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={useAiSummary}
                onChange={(e) => setUseAiSummary(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-cyan-400"
              />
              Synthesize Executive Summary with AI
            </label>
            <button
              type="submit"
              disabled={generating}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
            >
              <FileText className="w-3.5 h-3.5" />
              {generating ? 'Generating...' : 'Generate Snapshot'}
            </button>
          </div>
        </div>
      </form>

      <div className="space-y-4">
        {reports.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-400 rounded-lg bg-[#0E1729] border border-slate-800/90">
            No security reports generated yet.
          </div>
        ) : (
          reports.map((report) => (
            <div
              key={report.id}
              className="p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-4"
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h3 className="text-base font-semibold text-white">{report.title}</h3>
                  <div className="text-xs text-slate-400 mt-1">
                    {report.scopeSummary} · Score{' '}
                    <span className="font-mono text-cyan-300 tabular-nums">
                      {report.securityScore}/100
                    </span>{' '}
                    · {report.totalFindings} findings ({report.criticalCount} critical,{' '}
                    {report.highCount} high)
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => exportSecurityReportPdf(report, assets, vulnerabilities)}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download PDF
                </button>
              </div>
              <div className="p-4 rounded bg-[#070D1A] border border-slate-800 text-xs text-slate-300 leading-relaxed whitespace-pre-line">
                {report.executiveSummary}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
