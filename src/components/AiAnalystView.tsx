import { useEffect, useState } from 'react';
import { Bot, Send, Sparkles } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { AiAnalysisResult, VulnerabilityRecord } from '../types/cybersecos.ts';
import { SeverityIndicator } from './SeverityLabel.tsx';

interface AiAnalystViewProps {
  vulnerabilities: VulnerabilityRecord[];
  initialVulnId: number | null;
  onRefresh: () => Promise<void>;
  onError: (msg: string) => void;
}

interface CopilotMessage {
  role: 'analyst' | 'ai';
  content: string;
}

export function AiAnalystView({
  vulnerabilities,
  initialVulnId,
  onRefresh,
  onError,
}: AiAnalystViewProps) {
  const [selectedId, setSelectedId] = useState<number>(
    initialVulnId ?? vulnerabilities[0]?.id ?? 0,
  );
  const [analyzing, setAnalyzing] = useState(false);
  const [question, setQuestion] = useState('');
  const [asking, setAsking] = useState(false);
  const [messages, setMessages] = useState<CopilotMessage[]>([]);

  useEffect(() => {
    if (initialVulnId) {
      setSelectedId(initialVulnId);
    }
  }, [initialVulnId]);

  const selectedVuln =
    vulnerabilities.find((v) => v.id === selectedId) ?? vulnerabilities[0] ?? null;

  let parsedAnalysis: AiAnalysisResult | null = null;
  if (selectedVuln?.aiAnalysisJson) {
    try {
      parsedAnalysis = JSON.parse(selectedVuln.aiAnalysisJson) as AiAnalysisResult;
    } catch {
      parsedAnalysis = null;
    }
  }

  const handleAnalyzeFinding = async () => {
    if (!selectedVuln) return;
    setAnalyzing(true);
    try {
      const res = await authFetch(`/api/ai/analyze/${selectedVuln.id}`, {
        method: 'POST',
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'AI analysis failed');
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'AI analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAskCopilot = async (e: React.FormEvent, presetQuestion?: string) => {
    e.preventDefault();
    const q = (presetQuestion ?? question).trim();
    if (!q) return;
    setMessages((prev) => [...prev, { role: 'analyst', content: q }]);
    if (!presetQuestion) setQuestion('');
    setAsking(true);
    try {
      const res = await authFetch('/api/ai/copilot', {
        method: 'POST',
        body: JSON.stringify({ question: q }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'AI Analyst query failed');
      setMessages((prev) => [...prev, { role: 'ai', content: json.answer }]);
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'AI Analyst query failed.');
    } finally {
      setAsking(false);
    }
  };

  const suggestedPrompts = [
    'Which open findings should we prioritize first this sprint and why?',
    'Are any of the current findings likely false positives based on the evidence?',
    'Summarize remediation steps for all high and critical vulnerabilities.',
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">AI Security Analyst</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Evidence-backed risk triage, plain-language vulnerability explanations, false-positive detection, and remediation guidance.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Finding Deep-Dive Analyzer */}
        <div className="lg:col-span-7 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex-1 min-w-[220px]">
              <label className="block text-xs text-slate-400 mb-1.5">
                Select Finding for Deep-Dive Analysis
              </label>
              <select
                value={selectedVuln?.id ?? 0}
                onChange={(e) => setSelectedId(Number(e.target.value))}
                className="w-full px-3 py-2 text-xs bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
              >
                {vulnerabilities.length === 0 && <option value={0}>No findings available</option>}
                {vulnerabilities.map((v) => (
                  <option key={v.id} value={v.id}>
                    #{v.id} [{v.severity.toUpperCase()}] {v.title}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="button"
              disabled={!selectedVuln || analyzing}
              onClick={handleAnalyzeFinding}
              className="mt-5 inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {analyzing
                ? 'Analyzing...'
                : parsedAnalysis
                  ? 'Re-Run Analysis'
                  : 'Run AI Analysis'}
            </button>
          </div>

          {selectedVuln && (
            <div className="p-4 rounded bg-[#070D1A] border border-slate-800 space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span className="font-mono">
                  {selectedVuln.scannerSource} · {selectedVuln.cweId} · CVSS {selectedVuln.cvssScore}
                </span>
                <SeverityIndicator severity={selectedVuln.severity} />
              </div>
              <div className="text-sm font-medium text-white">{selectedVuln.title}</div>
              <div className="text-xs font-mono text-slate-400 break-words">
                Evidence: {selectedVuln.evidence}
              </div>
            </div>
          )}

          {!parsedAnalysis ? (
            <div className="py-10 text-center text-xs text-slate-400 border border-dashed border-slate-800 rounded-md">
              Click "Run AI Analysis" to generate a plain-language breakdown, false-positive check, and evidence-cited remediation plan.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-4 p-4 rounded bg-[#070D1A] border border-slate-800">
                <div>
                  <div className="text-slate-400">Priority Tier</div>
                  <div className="text-sm font-semibold text-cyan-300 mt-0.5">
                    {parsedAnalysis.priorityTier}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">False Positive Likelihood</div>
                  <div className="text-sm font-semibold text-emerald-400 mt-0.5">
                    {parsedAnalysis.falsePositiveLikelihood}
                  </div>
                </div>
              </div>

              <div>
                <h4 className="font-semibold text-white mb-1">Plain-Language Explanation</h4>
                <p className="text-slate-300 leading-relaxed">
                  {parsedAnalysis.plainLanguageSummary}
                </p>
              </div>

              <div>
                <h4 className="font-semibold text-white mb-1">Risk Prioritization</h4>
                <p className="text-slate-300 leading-relaxed">
                  {parsedAnalysis.riskPrioritization}
                </p>
              </div>

              <div>
                <h4 className="font-semibold text-white mb-1">False-Positive Evaluation</h4>
                <p className="text-slate-300 leading-relaxed">
                  {parsedAnalysis.falsePositiveReasoning}
                </p>
              </div>

              <div>
                <h4 className="font-semibold text-white mb-1.5">Recommended Remediation Steps</h4>
                <ol className="list-decimal list-inside space-y-1.5 text-slate-300 leading-relaxed">
                  {parsedAnalysis.remediationSteps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              <div className="pt-3 border-t border-slate-800">
                <h4 className="font-semibold text-slate-300 mb-1.5">Referenced Evidence</h4>
                <ul className="space-y-1 font-mono text-[11px] text-slate-400">
                  {parsedAnalysis.evidenceCitations.map((cite, i) => (
                    <li key={i}>• {cite}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>

        {/* Interactive Security Copilot */}
        <div className="lg:col-span-5 p-6 rounded-lg bg-[#0E1729] border border-slate-800/90 flex flex-col h-[620px]">
          <div className="flex items-center gap-2 pb-3 border-b border-slate-800">
            <Bot className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">Inventory Copilot</h3>
          </div>

          <div className="flex-1 overflow-y-auto py-4 space-y-3">
            {messages.length === 0 ? (
              <div className="space-y-3">
                <p className="text-xs text-slate-400 leading-relaxed">
                  Ask questions grounded in your live PostgreSQL asset inventory and normalized findings.
                </p>
                <div className="space-y-2">
                  {suggestedPrompts.map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      onClick={(e) => handleAskCopilot(e, prompt)}
                      disabled={asking}
                      className="w-full text-left p-3 text-xs text-slate-300 hover:text-white bg-[#070D1A] hover:bg-slate-800/70 border border-slate-800 rounded-md transition-colors cursor-pointer"
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((msg, idx) => (
                <div
                  key={idx}
                  className={`p-3.5 rounded-md text-xs leading-relaxed whitespace-pre-wrap ${
                    msg.role === 'analyst'
                      ? 'bg-cyan-500/10 border border-cyan-500/25 text-cyan-100 ml-6'
                      : 'bg-[#070D1A] border border-slate-800 text-slate-200 mr-4'
                  }`}
                >
                  <div className="text-[11px] font-medium text-slate-400 mb-1">
                    {msg.role === 'analyst' ? 'Security Analyst' : 'CyberSecOS AI'}
                  </div>
                  {msg.content}
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={(e) => handleAskCopilot(e)}
            className="pt-3 border-t border-slate-800 flex items-center gap-2"
          >
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask about priorities, CWEs, or remediation..."
              className="flex-1 px-3 py-2 text-xs bg-[#070D1A] border border-slate-700 rounded-md text-white focus:outline-none focus:border-cyan-400"
            />
            <button
              type="submit"
              disabled={asking || !question.trim()}
              aria-label="Send query"
              className="p-2 bg-cyan-400 hover:bg-cyan-300 text-slate-950 rounded-md transition-colors cursor-pointer disabled:opacity-50"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
