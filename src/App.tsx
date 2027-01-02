import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Gauge,
  LayoutDashboard,
  Menu,
  Moon,
  ScrollText,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  X,
} from 'lucide-react';
import type {
  BenchmarkReport,
  DashboardStats,
  HttpRequestInput,
  IpRule,
  IpRuleAction,
  PolicyConfig,
  RequestLog,
  WafCategory,
  WafRule,
} from './shared/types';
import { ANALYZER_PRESETS } from './shared/seedData';
import { wafApi } from './api/client';
import { OverviewView } from './components/OverviewView';
import { RequestAnalyzerView } from './components/RequestAnalyzerView';
import { TrafficLogsView } from './components/TrafficLogsView';
import { RulesView } from './components/RulesView';
import { BenchmarkPolicyView } from './components/BenchmarkPolicyView';
import { ExplanationDrawer } from './components/ExplanationDrawer';

type TabId = 'overview' | 'analyzer' | 'logs' | 'rules' | 'benchmark';

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'analyzer', label: 'Request Analyzer', icon: Activity },
  { id: 'logs', label: 'Traffic Logs', icon: ScrollText },
  { id: 'rules', label: 'Security Rules', icon: SlidersHorizontal },
  { id: 'benchmark', label: 'Benchmark & Policy', icon: Gauge },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('cleargate-theme') === 'dark';
    } catch {
      return false;
    }
  });

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [policy, setPolicy] = useState<PolicyConfig | null>(null);
  const [ipRules, setIpRules] = useState<IpRule[]>([]);
  const [rules, setRules] = useState<WafRule[]>([]);
  const [logs, setLogs] = useState<RequestLog[]>([]);
  const [logsTotal, setLogsTotal] = useState(0);
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);

  const [loadingInitial, setLoadingInitial] = useState(true);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [runningBenchmark, setRunningBenchmark] = useState(false);
  const [globalError, setGlobalError] = useState<string | null>(null);

  // Log filters
  const [logSearch, setLogSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [schemeFilter, setSchemeFilter] = useState('all');

  // Shared drawer & prefill
  const [selectedLog, setSelectedLog] = useState<RequestLog | null>(null);
  const [analyzerPrefill, setAnalyzerPrefill] = useState<HttpRequestInput | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
    try {
      localStorage.setItem('cleargate-theme', darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage restrictions
    }
  }, [darkMode]);

  const refreshStats = useCallback(async () => {
    const data = await wafApi.getStats();
    setStats(data.stats);
    setPolicy(data.policy);
  }, []);

  const refreshLogs = useCallback(async () => {
    setLoadingLogs(true);
    try {
      const data = await wafApi.getLogs({
        search: logSearch,
        decision: decisionFilter,
        category: categoryFilter,
        scheme: schemeFilter,
        limit: 120,
      });
      setLogs(data.logs);
      setLogsTotal(data.total);
    } finally {
      setLoadingLogs(false);
    }
  }, [logSearch, decisionFilter, categoryFilter, schemeFilter]);

  const refreshRulesAndPolicy = useCallback(async () => {
    const [rulesRes, policyRes] = await Promise.all([wafApi.getRules(), wafApi.getPolicy()]);
    setRules(rulesRes.rules);
    setPolicy(policyRes.policy);
    setIpRules(policyRes.ipRules);
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [statsRes, rulesRes, policyRes, logsRes, benchRes] = await Promise.all([
          wafApi.getStats(),
          wafApi.getRules(),
          wafApi.getPolicy(),
          wafApi.getLogs({ limit: 120 }),
          wafApi.getLatestBenchmark(),
        ]);
        if (!active) return;
        setStats(statsRes.stats);
        setPolicy(statsRes.policy);
        setRules(rulesRes.rules);
        setIpRules(policyRes.ipRules);
        setLogs(logsRes.logs);
        setLogsTotal(logsRes.total);
        setBenchmark(benchRes.report);
        setGlobalError(null);
      } catch (err) {
        if (active) {
          setGlobalError(err instanceof Error ? err.message : 'Unable to load WAF backend data.');
        }
      } finally {
        if (active) setLoadingInitial(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (loadingInitial) return;
    const timer = setTimeout(() => {
      refreshLogs().catch(() => {});
    }, 150);
    return () => clearTimeout(timer);
  }, [logSearch, decisionFilter, categoryFilter, schemeFilter, loadingInitial, refreshLogs]);

  const handleToggleMode = async () => {
    if (!policy) return;
    const nextMode = policy.mode === 'prevention' ? 'monitor' : 'prevention';
    try {
      const res = await wafApi.updatePolicy({ mode: nextMode });
      setPolicy(res.policy);
      setGlobalError(null);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Failed to switch mode.');
    }
  };

  const handleOpenInAnalyzer = (req: HttpRequestInput) => {
    setSelectedLog(null);
    setAnalyzerPrefill(req);
    setActiveTab('analyzer');
  };

  const handleTestCategory = (cat: WafCategory) => {
    const presetMap: Record<WafCategory, string> = {
      sqli: 'p-sqli-union',
      xss: 'p-xss-img',
      path_traversal: 'p-pt-etc',
      cmd_injection: 'p-header-cmd',
    };
    const preset = ANALYZER_PRESETS.find((p) => p.id === presetMap[cat]);
    if (preset) {
      setAnalyzerPrefill(preset.request);
    }
    setActiveTab('analyzer');
  };

  const handleClearLogs = async () => {
    await wafApi.clearLogs();
    await Promise.all([refreshLogs(), refreshStats()]);
  };

  const handleToggleRule = async (rule: WafRule) => {
    const res = await wafApi.updateRule(rule.id, { enabled: !rule.enabled });
    setRules((prev) => prev.map((r) => (r.id === rule.id ? res.rule : r)));
    await refreshStats();
  };

  const handleCreateRule = async (payload: Parameters<typeof wafApi.createRule>[0]) => {
    const res = await wafApi.createRule(payload);
    setRules((prev) => [...prev, res.rule]);
    await refreshStats();
  };

  const handleUpdateRule = async (id: string, patch: Partial<WafRule>) => {
    const res = await wafApi.updateRule(id, patch);
    setRules((prev) => prev.map((r) => (r.id === id ? res.rule : r)));
    await refreshStats();
  };

  const handleDeleteRule = async (id: string) => {
    await wafApi.deleteRule(id);
    setRules((prev) => prev.filter((r) => r.id !== id));
    await refreshStats();
  };

  const handleRunBenchmark = async () => {
    setRunningBenchmark(true);
    try {
      const res = await wafApi.runBenchmark();
      setBenchmark(res.report);
      setGlobalError(null);
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : 'Failed to run benchmark.');
    } finally {
      setRunningBenchmark(false);
    }
  };

  const handleUpdatePolicy = async (patch: Partial<PolicyConfig>) => {
    const res = await wafApi.updatePolicy(patch);
    setPolicy(res.policy);
    await refreshStats();
  };

  const handleCreateIpRule = async (payload: { cidr: string; action: IpRuleAction; reason: string }) => {
    const res = await wafApi.createIpRule(payload);
    setIpRules((prev) => [res.ipRule, ...prev]);
  };

  const handleDeleteIpRule = async (id: string) => {
    await wafApi.deleteIpRule(id);
    setIpRules((prev) => prev.filter((r) => r.id !== id));
  };

  const handleResetDemoData = async () => {
    await wafApi.resetDemoData();
    await Promise.all([refreshStats(), refreshLogs(), refreshRulesAndPolicy()]);
    const benchRes = await wafApi.getLatestBenchmark();
    setBenchmark(benchRes.report);
  };

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Overview';

  const sidebarContent = (
    <div className="flex flex-col h-full">
      {/* Brand Wordmark */}
      <div className="flex items-center justify-between gap-2 h-16 px-5 border-b border-slate-200 dark:border-slate-800 shrink-0">
        <button
          type="button"
          onClick={() => {
            setActiveTab('overview');
            setMobileNavOpen(false);
          }}
          className="inline-flex items-center gap-2.5 text-left whitespace-nowrap shrink-0"
        >
          <ShieldCheck className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">
            ClearGate
          </span>
        </button>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveTab(item.id);
                setMobileNavOpen(false);
              }}
              aria-current={active ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                active
                  ? 'bg-blue-50 text-blue-800 dark:bg-blue-950/50 dark:text-blue-300'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              {item.label}
            </button>
          );
        })}
      </nav>

      {/* Live Mode Control */}
      <div className="p-4 border-t border-slate-200 dark:border-slate-800 shrink-0">
        <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 p-3">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Enforcement mode
          </div>
          <div className="mt-1 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              {policy?.mode === 'monitor' ? 'Monitor only' : 'Prevention (Block)'}
            </span>
            <button
              type="button"
              disabled={!policy}
              onClick={handleToggleMode}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              Switch
            </button>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] text-[#0F172A] dark:bg-[#0B1120] dark:text-[#F1F5F9]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 bg-white dark:bg-[#0F172A] border-r border-slate-200 dark:border-slate-800 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Sidebar Overlay */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden flex bg-slate-950/40"
          onClick={() => setMobileNavOpen(false)}
        >
          <aside
            className="w-64 h-full bg-white dark:bg-[#0F172A] border-r border-slate-200 dark:border-slate-800"
            onClick={(e) => e.stopPropagation()}
          >
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar */}
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm font-medium text-slate-500 dark:text-slate-400 truncate whitespace-nowrap">
              <span className="hidden sm:inline">
                ClearGate <span className="mx-1.5 text-slate-300 dark:text-slate-600">/</span>{' '}
              </span>
              <span className="text-slate-900 dark:text-slate-100">{currentNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
              className="p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors shrink-0"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            {activeTab !== 'analyzer' && (
              <button
                type="button"
                onClick={() => setActiveTab('analyzer')}
                className="px-3 sm:px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <span className="sm:hidden">Analyze</span>
                <span className="hidden sm:inline">Analyze Request</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 w-full max-w-[1320px] mx-auto px-4 sm:px-6 lg:px-8 py-6 lg:py-8">
          {globalError && (
            <div
              role="alert"
              className="mb-5 text-sm text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 rounded-lg px-4 py-3 flex items-center justify-between gap-3"
            >
              <span>{globalError}</span>
              <button
                type="button"
                onClick={() => setGlobalError(null)}
                aria-label="Dismiss error message"
                className="p-1 hover:opacity-80"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {activeTab === 'overview' && (
            <OverviewView
              stats={stats}
              policy={policy}
              recentLogs={logs}
              loading={loadingInitial}
              onSelectLog={setSelectedLog}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === 'analyzer' && (
            <RequestAnalyzerView
              policy={policy}
              initialRequest={analyzerPrefill}
              onConsumeInitialRequest={() => setAnalyzerPrefill(null)}
              onAnalyzed={() => {
                refreshStats().catch(() => {});
                refreshLogs().catch(() => {});
              }}
            />
          )}

          {activeTab === 'logs' && (
            <TrafficLogsView
              logs={logs}
              total={logsTotal}
              loading={loadingLogs}
              search={logSearch}
              decisionFilter={decisionFilter}
              categoryFilter={categoryFilter}
              schemeFilter={schemeFilter}
              onSearchChange={setLogSearch}
              onDecisionChange={setDecisionFilter}
              onCategoryChange={setCategoryFilter}
              onSchemeChange={setSchemeFilter}
              onSelectLog={setSelectedLog}
              onClearLogs={handleClearLogs}
              onNavigateAnalyzer={() => setActiveTab('analyzer')}
            />
          )}

          {activeTab === 'rules' && (
            <RulesView
              rules={rules}
              loading={loadingInitial}
              onToggleRule={handleToggleRule}
              onCreateRule={handleCreateRule}
              onUpdateRule={handleUpdateRule}
              onDeleteRule={handleDeleteRule}
              onTestCategory={handleTestCategory}
            />
          )}

          {activeTab === 'benchmark' && (
            <BenchmarkPolicyView
              benchmark={benchmark}
              runningBenchmark={runningBenchmark}
              policy={policy}
              ipRules={ipRules}
              onRunBenchmark={handleRunBenchmark}
              onUpdatePolicy={handleUpdatePolicy}
              onCreateIpRule={handleCreateIpRule}
              onDeleteIpRule={handleDeleteIpRule}
              onResetDemoData={handleResetDemoData}
            />
          )}
        </main>
      </div>

      {/* Explainable Request Slide-Over Drawer */}
      <ExplanationDrawer
        log={selectedLog}
        onClose={() => setSelectedLog(null)}
        onOpenInAnalyzer={handleOpenInAnalyzer}
      />
    </div>
  );
}
