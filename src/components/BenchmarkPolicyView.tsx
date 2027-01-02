import { useState, type FormEvent } from 'react';
import { Play, Plus, RotateCcw, Trash2 } from 'lucide-react';
import type {
  BenchmarkReport,
  IpRule,
  IpRuleAction,
  PolicyConfig,
  WafMode,
} from '../shared/types';
import { formatTimeShort } from './FormatHelpers';

interface BenchmarkPolicyViewProps {
  benchmark: BenchmarkReport | null;
  runningBenchmark: boolean;
  policy: PolicyConfig | null;
  ipRules: IpRule[];
  onRunBenchmark: () => Promise<void>;
  onUpdatePolicy: (patch: Partial<PolicyConfig>) => Promise<void>;
  onCreateIpRule: (payload: { cidr: string; action: IpRuleAction; reason: string }) => Promise<void>;
  onDeleteIpRule: (id: string) => Promise<void>;
  onResetDemoData: () => Promise<void>;
}

export function BenchmarkPolicyView({
  benchmark,
  runningBenchmark,
  policy,
  ipRules,
  onRunBenchmark,
  onUpdatePolicy,
  onCreateIpRule,
  onDeleteIpRule,
  onResetDemoData,
}: BenchmarkPolicyViewProps) {
  const [caseFilter, setCaseFilter] = useState<'all' | 'errors' | 'malicious' | 'benign'>('all');
  const [cidr, setCidr] = useState('');
  const [action, setAction] = useState<IpRuleAction>('deny');
  const [reason, setReason] = useState('');
  const [ipError, setIpError] = useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [policyNotice, setPolicyNotice] = useState<string | null>(null);
  const [resetting, setResetting] = useState(false);

  const [thresholdDraft, setThresholdDraft] = useState<number | null>(null);
  const [rateReqDraft, setRateReqDraft] = useState<number | null>(null);
  const [rateWinDraft, setRateWinDraft] = useState<number | null>(null);
  const [decodeDraft, setDecodeDraft] = useState<number | null>(null);

  const currentThreshold = thresholdDraft ?? policy?.anomalyThreshold ?? 5;
  const currentRateReq = rateReqDraft ?? policy?.rateLimitRequests ?? 60;
  const currentRateWin = rateWinDraft ?? policy?.rateLimitWindowSec ?? 60;
  const currentDecode = decodeDraft ?? policy?.maxDecodePasses ?? 5;

  const handleSavePolicy = async (e: FormEvent) => {
    e.preventDefault();
    setSavingPolicy(true);
    setPolicyNotice(null);
    try {
      await onUpdatePolicy({
        anomalyThreshold: currentThreshold,
        rateLimitRequests: currentRateReq,
        rateLimitWindowSec: currentRateWin,
        maxDecodePasses: currentDecode,
      });
      setThresholdDraft(null);
      setRateReqDraft(null);
      setRateWinDraft(null);
      setDecodeDraft(null);
      setPolicyNotice('Policy thresholds saved.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleAddIpRule = async (e: FormEvent) => {
    e.preventDefault();
    setIpError(null);
    try {
      await onCreateIpRule({ cidr, action, reason });
      setCidr('');
      setReason('');
    } catch (err) {
      setIpError(err instanceof Error ? err.message : 'Invalid IP/CIDR entry.');
    }
  };

  const handleReset = async () => {
    setResetting(true);
    try {
      await onResetDemoData();
      setPolicyNotice('Demo rules, logs, and policy reset.');
    } finally {
      setResetting(false);
    }
  };

  const filteredCases = (benchmark?.results ?? []).filter((r) => {
    if (caseFilter === 'errors') return r.outcome === 'FP' || r.outcome === 'FN';
    if (caseFilter === 'malicious') return r.expectedMalicious;
    if (caseFilter === 'benign') return !r.expectedMalicious;
    return true;
  });

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Benchmark &amp; policy
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Evaluate detection accuracy, false positives, and added inspection latency against the active ruleset, then tune thresholds and IP access lists.
          </p>
        </div>
        <button
          type="button"
          onClick={onRunBenchmark}
          disabled={runningBenchmark}
          className="self-start sm:self-auto inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0"
        >
          <Play className="w-3.5 h-3.5" aria-hidden="true" />
          {runningBenchmark ? 'Running suite…' : 'Run benchmark'}
        </button>
      </div>

      {/* Benchmark Section */}
      {benchmark && (
        <section className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Detection rate (Recall)</p>
              <p className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                {benchmark.recallPct}%
              </p>
            </div>
            <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">False positive rate</p>
              <p className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {benchmark.fprPct}%
              </p>
            </div>
            <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Precision</p>
              <p className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {benchmark.precisionPct}%
              </p>
            </div>
            <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Accuracy</p>
              <p className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {benchmark.accuracyPct}%
              </p>
            </div>
            <div className="col-span-2 lg:col-span-1 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              <p className="text-xs text-slate-500 dark:text-slate-400">Latency (p50 / p95)</p>
              <p className="mt-1.5 text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                {benchmark.p50LatencyMs.toFixed(2)} / {benchmark.p95LatencyMs.toFixed(2)}
                <span className="text-xs font-normal text-slate-500 dark:text-slate-400 ml-1">ms</span>
              </p>
            </div>
          </div>

          <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
              <div className="text-xs text-slate-600 dark:text-slate-400 tabular-nums font-mono">
                TP {benchmark.tp} · TN {benchmark.tn} · FP {benchmark.fp} · FN {benchmark.fn} · {benchmark.activeRulesCount} active rules · ran {formatTimeShort(benchmark.ranAt)}
              </div>
              <div className="inline-flex items-center p-1 bg-slate-100 dark:bg-slate-900 rounded-md">
                {(['all', 'errors', 'malicious', 'benign'] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setCaseFilter(tab)}
                    className={`px-2.5 py-1 text-xs font-medium rounded capitalize transition-colors whitespace-nowrap ${
                      caseFilter === tab
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {tab === 'errors' ? 'FP / FN' : tab}
                  </button>
                ))}
              </div>
            </div>

            {filteredCases.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                {caseFilter === 'errors'
                  ? 'Zero false positives or false negatives on the current ruleset.'
                  : 'No benchmark cases in this filter.'}
              </div>
            ) : (
              <div className="overflow-x-auto max-h-80 overflow-y-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="sticky top-0 bg-slate-50 dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <tr>
                      <th className="py-2.5 px-5 whitespace-nowrap">Case</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Expected</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Outcome</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Rule / Field</th>
                      <th className="py-2.5 px-5 text-right whitespace-nowrap">Latency</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                    {filteredCases.map((c) => (
                      <tr key={c.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-2.5 px-5">
                          <div className="font-medium text-slate-900 dark:text-slate-100">{c.label}</div>
                          <div className="text-slate-500 dark:text-slate-400">{c.note}</div>
                        </td>
                        <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {c.expectedMalicious ? `Attack (${c.expectedCategory})` : 'Benign'}
                        </td>
                        <td className="py-2.5 px-4 font-mono font-semibold whitespace-nowrap">
                          <span
                            className={
                              c.outcome === 'TP' || c.outcome === 'TN'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-red-700 dark:text-red-400'
                            }
                          >
                            {c.outcome}
                          </span>
                          <span className="text-slate-400 font-normal ml-1.5">
                            ({c.decision})
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {c.primaryRuleId ? `${c.primaryRuleId} · ${c.primaryComponent}` : '—'}
                        </td>
                        <td className="py-2.5 px-5 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {c.latencyMs.toFixed(2)} ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Policy + IP Rules Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Policy Config */}
        <section className="lg:col-span-6 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Decision engine policy
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-5">
            Changes take effect immediately across both the Request Analyzer and the live sandbox endpoint.
          </p>

          {policy && (
            <form onSubmit={handleSavePolicy} className="space-y-5">
              <div>
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-2">
                  Operating mode
                </span>
                <div className="inline-flex p-1 bg-slate-100 dark:bg-slate-900 rounded-md">
                  {(['prevention', 'monitor'] as WafMode[]).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => onUpdatePolicy({ mode })}
                      className={`px-4 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                        policy.mode === mode
                          ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                          : 'text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      {mode === 'prevention' ? 'Prevention (Block 403)' : 'Monitor (Observe only)'}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <label htmlFor="policy-threshold" className="font-medium text-slate-600 dark:text-slate-400">
                    Anomaly score threshold
                  </label>
                  <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {currentThreshold}
                  </span>
                </div>
                <input
                  id="policy-threshold"
                  type="range"
                  min={2}
                  max={15}
                  value={currentThreshold}
                  onChange={(e) => setThresholdDraft(Number(e.target.value))}
                  className="w-full accent-blue-700"
                />
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  Lower values catch weaker combinations more aggressively; higher values reduce false positives.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label htmlFor="policy-rl-req" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Rate limit (req)
                  </label>
                  <input
                    id="policy-rl-req"
                    type="number"
                    min={5}
                    max={1000}
                    value={currentRateReq}
                    onChange={(e) => setRateReqDraft(Number(e.target.value))}
                    className="w-full h-9 px-3 text-sm font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="policy-rl-win" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Window (sec)
                  </label>
                  <input
                    id="policy-rl-win"
                    type="number"
                    min={5}
                    max={3600}
                    value={currentRateWin}
                    onChange={(e) => setRateWinDraft(Number(e.target.value))}
                    className="w-full h-9 px-3 text-sm font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div>
                  <label htmlFor="policy-decode" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Decode passes
                  </label>
                  <input
                    id="policy-decode"
                    type="number"
                    min={1}
                    max={6}
                    value={currentDecode}
                    onChange={(e) => setDecodeDraft(Number(e.target.value))}
                    className="w-full h-9 px-3 text-sm font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              {policyNotice && (
                <p className="text-xs text-emerald-700 dark:text-emerald-400">{policyNotice}</p>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="submit"
                  disabled={savingPolicy}
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md whitespace-nowrap"
                >
                  {savingPolicy ? 'Saving…' : 'Save policy'}
                </button>
                <button
                  type="button"
                  disabled={resetting}
                  onClick={handleReset}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-md whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  {resetting ? 'Resetting…' : 'Reset demo data'}
                </button>
              </div>
            </form>
          )}
        </section>

        {/* IP Allow / Deny List */}
        <section className="lg:col-span-6 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            IP access control
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-4">
            Evaluated first in the inspection pipeline. Supports exact IPv4 addresses and CIDR blocks.
          </p>

          <form onSubmit={handleAddIpRule} className="space-y-3 mb-5">
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
              <input
                type="text"
                aria-label="IP address or CIDR"
                required
                value={cidr}
                onChange={(e) => setCidr(e.target.value)}
                placeholder="203.0.113.10 or 10.0.0.0/24"
                className="sm:col-span-6 h-9 px-3 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
              />
              <select
                aria-label="IP rule action"
                value={action}
                onChange={(e) => setAction(e.target.value as IpRuleAction)}
                className="sm:col-span-3 h-9 px-2.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
              >
                <option value="deny">Deny (403)</option>
                <option value="allow">Allow</option>
              </select>
              <button
                type="submit"
                className="sm:col-span-3 inline-flex items-center justify-center gap-1 h-9 px-3 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                Add entry
              </button>
            </div>
            <input
              type="text"
              aria-label="Reason for IP rule"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Reason (optional, shown in plain-language explanation)"
              className="w-full h-9 px-3 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
            />
            {ipError && (
              <p role="alert" className="text-xs text-red-700 dark:text-red-400">
                {ipError}
              </p>
            )}
          </form>

          <div className="border border-slate-200 dark:border-slate-800 rounded-md divide-y divide-slate-100 dark:divide-slate-800">
            {ipRules.length === 0 ? (
              <p className="p-4 text-xs text-slate-500 dark:text-slate-400">No IP access entries configured.</p>
            ) : (
              ipRules.map((entry) => (
                <div key={entry.id} className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                        {entry.cidr}
                      </span>
                      <span
                        className={`text-xs font-medium ${
                          entry.action === 'deny'
                            ? 'text-red-700 dark:text-red-400'
                            : 'text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        {entry.action === 'deny' ? 'Deny' : 'Allow'}
                      </span>
                    </div>
                    <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {entry.reason}
                    </p>
                  </div>
                  <button
                    type="button"
                    aria-label={`Delete IP rule ${entry.cidr}`}
                    onClick={() => onDeleteIpRule(entry.id)}
                    className="p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400 rounded shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
