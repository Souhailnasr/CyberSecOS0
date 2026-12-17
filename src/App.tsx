import { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Activity,
  Bot,
  FileBarChart,
  Globe,
  LogOut,
  Menu,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { AiAnalystView } from './components/AiAnalystView.tsx';
import { AssetsView } from './components/AssetsView.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { ReportsView } from './components/ReportsView.tsx';
import { ScansView } from './components/ScansView.tsx';
import { SettingsView } from './components/SettingsView.tsx';
import { VulnerabilitiesView } from './components/VulnerabilitiesView.tsx';
import { auth, authFetch, logOut, signInWithGoogle } from './lib/firebase.ts';
import type { NavTab, WorkspaceData } from './types/cybersecos.ts';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'assets', label: 'Assets', icon: Globe },
  { id: 'scans', label: 'Scans', icon: Radar },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { id: 'ai_analyst', label: 'AI Analyst', icon: Bot },
  { id: 'reports', label: 'Reports', icon: FileBarChart },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [workspace, setWorkspace] = useState<WorkspaceData | null>(null);
  const [loading, setLoading] = useState(false);
  const [clearingDemo, setClearingDemo] = useState(false);
  const [aiSelectedVulnId, setAiSelectedVulnId] = useState<number | null>(null);
  const [banner, setBanner] = useState<{ type: 'error' | 'success'; text: string } | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => {
      setFirebaseUser(user);
      setAuthReady(true);
    });
    return unsub;
  }, []);

  const fetchWorkspace = useCallback(async () => {
    if (!auth.currentUser) return;
    setLoading(true);
    try {
      const res = await authFetch('/api/overview');
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to load CyberSecOS workspace');
      setWorkspace(json);
    } catch (err) {
      setBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to reach CyberSecOS backend.',
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (firebaseUser) {
      fetchWorkspace();
    } else {
      setWorkspace(null);
    }
  }, [firebaseUser, fetchWorkspace]);

  const handleSignIn = async () => {
    setBanner(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Sign-in cancelled or failed.',
      });
    }
  };

  const handleClearDemo = async () => {
    setClearingDemo(true);
    try {
      const res = await authFetch('/api/demo', { method: 'DELETE' });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to clear demo data');
      await fetchWorkspace();
      setBanner({ type: 'success', text: 'Demo dataset cleared from workspace.' });
    } catch (err) {
      setBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to clear demo data.',
      });
    } finally {
      setClearingDemo(false);
    }
  };

  const handleSeedDemo = async () => {
    try {
      const res = await authFetch('/api/demo/seed', { method: 'POST' });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to seed demo data');
      await fetchWorkspace();
      setBanner({
        type: 'success',
        text: json.seeded ? 'Demo dataset restored.' : json.message,
      });
    } catch (err) {
      setBanner({
        type: 'error',
        text: err instanceof Error ? err.message : 'Failed to seed demo data.',
      });
    }
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#070D1A] flex items-center justify-center text-sm text-slate-400">
        Initializing CyberSecOS session...
      </div>
    );
  }

  if (!firebaseUser) {
    return (
      <div className="min-h-screen bg-[#070D1A] flex items-center justify-center p-6">
        <div className="w-full max-w-md p-8 rounded-lg bg-[#0E1729] border border-slate-800 space-y-6">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-md bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white tracking-tight">CyberSecOS</h1>
              <p className="text-xs text-slate-400">Security Operations &amp; Vulnerability Assessment</p>
            </div>
          </div>

          <div className="space-y-2 text-xs text-slate-300 leading-relaxed">
            <p>
              Sign in to access your authorized asset registry, non-destructive vulnerability scanners, AI security analyst, and PDF assessment reporting.
            </p>
            <p className="text-slate-400">
              All assessments are strictly gated by explicit target authorization and immutable audit logging.
            </p>
          </div>

          {banner && (
            <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {banner.text}
            </div>
          )}

          <button
            type="button"
            onClick={handleSignIn}
            className="w-full py-2.5 px-4 text-sm font-medium text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors cursor-pointer"
          >
            Sign in with Google
          </button>
        </div>
      </div>
    );
  }

  const activeNavMeta = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#070D1A] text-slate-100 flex">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0B1222] border-r border-slate-800/90 flex flex-col transition-transform lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-800/90 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-cyan-400 shrink-0" />
            <span className="text-base font-bold tracking-tight text-white whitespace-nowrap">
              CyberSecOS
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-cyan-500/12 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/40'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/90 space-y-3">
          <div className="text-xs">
            <div className="font-medium text-slate-200 truncate">
              {workspace?.user.displayName ?? firebaseUser.displayName ?? 'Analyst'}
            </div>
            <div className="text-slate-400 truncate">
              {workspace?.user.email ?? firebaseUser.email}
            </div>
          </div>
          <button
            type="button"
            onClick={() => logOut()}
            className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-300 hover:text-white bg-slate-800/70 hover:bg-slate-800 rounded-md transition-colors cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 px-6 border-b border-slate-800/90 bg-[#070D1A] flex items-center justify-between gap-6 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden text-slate-300 hover:text-white cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-400">CyberSecOS</span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <span className="font-medium text-white truncate">{activeNavMeta.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setActiveTab('scans')}
              className="px-4 py-2 text-xs font-medium text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              New Scan
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1360px] w-full mx-auto space-y-5">
          {banner && (
            <div
              className={`flex items-center justify-between gap-4 px-4 py-3 rounded-md border text-xs ${
                banner.type === 'error'
                  ? 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
              }`}
            >
              <span>{banner.text}</span>
              <button
                type="button"
                onClick={() => setBanner(null)}
                className="text-current opacity-70 hover:opacity-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {loading && !workspace ? (
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 animate-pulse">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="h-28 rounded-lg bg-[#0E1729] border border-slate-800/80" />
              ))}
            </div>
          ) : !workspace ? (
            <div className="p-8 rounded-lg bg-[#0E1729] border border-slate-800 text-center space-y-3">
              <p className="text-sm text-slate-300">Unable to load workspace data.</p>
              <button
                type="button"
                onClick={fetchWorkspace}
                className="px-4 py-2 text-xs font-medium text-slate-950 bg-cyan-400 rounded-md cursor-pointer"
              >
                Retry
              </button>
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewView
                  data={workspace}
                  onNavigate={setActiveTab}
                  onClearDemo={handleClearDemo}
                  clearingDemo={clearingDemo}
                />
              )}
              {activeTab === 'assets' && (
                <AssetsView
                  assets={workspace.assets}
                  userEmail={workspace.user.email}
                  onRefresh={fetchWorkspace}
                  onError={(text) => setBanner({ type: 'error', text })}
                />
              )}
              {activeTab === 'scans' && (
                <ScansView
                  assets={workspace.assets}
                  scans={workspace.scans}
                  onRefresh={fetchWorkspace}
                  onError={(text) => setBanner({ type: 'error', text })}
                  onSuccess={(text) => setBanner({ type: 'success', text })}
                />
              )}
              {activeTab === 'vulnerabilities' && (
                <VulnerabilitiesView
                  vulnerabilities={workspace.vulnerabilities}
                  assets={workspace.assets}
                  onRefresh={fetchWorkspace}
                  onOpenAiAnalyst={(vulnId) => {
                    setAiSelectedVulnId(vulnId);
                    setActiveTab('ai_analyst');
                  }}
                  onError={(text) => setBanner({ type: 'error', text })}
                  onSuccess={(text) => setBanner({ type: 'success', text })}
                />
              )}
              {activeTab === 'ai_analyst' && (
                <AiAnalystView
                  vulnerabilities={workspace.vulnerabilities}
                  initialVulnId={aiSelectedVulnId}
                  onRefresh={fetchWorkspace}
                  onError={(text) => setBanner({ type: 'error', text })}
                />
              )}
              {activeTab === 'reports' && (
                <ReportsView
                  reports={workspace.reports}
                  assets={workspace.assets}
                  vulnerabilities={workspace.vulnerabilities}
                  onRefresh={fetchWorkspace}
                  onError={(text) => setBanner({ type: 'error', text })}
                  onSuccess={(text) => setBanner({ type: 'success', text })}
                />
              )}
              {activeTab === 'settings' && (
                <SettingsView
                  user={workspace.user}
                  auditLogs={workspace.auditLogs}
                  onRefresh={fetchWorkspace}
                  onSeedDemo={handleSeedDemo}
                  onError={(text) => setBanner({ type: 'error', text })}
                  onSuccess={(text) => setBanner({ type: 'success', text })}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
