import { ArrowRight } from 'lucide-react';
import type { DashboardStats, PolicyConfig, RequestLog } from '../shared/types';
import { CATEGORY_SHORT_LABELS, DecisionText, formatHttpTarget, formatRelativeTime } from './FormatHelpers';

interface OverviewViewProps {
  stats: DashboardStats | null;
  policy: PolicyConfig | null;
  recentLogs: RequestLog[];
  loading: boolean;
  onSelectLog: (log: RequestLog) => void;
  onNavigate: (tab: 'overview' | 'analyzer' | 'logs' | 'rules' | 'benchmark') => void;
}

export function OverviewView({
  stats,
  policy,
  recentLogs,
  loading,
  onSelectLog,
  onNavigate,
}: OverviewViewProps) {
  if (loading && !stats) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => (
            <div
              key={i}
              className="h-28 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] animate-pulse"
            />
          ))}
        </div>
        <div className="h-72 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] animate-pulse" />
      </div>
    );
  }

  if (!stats || !policy) {
    return (
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A] p-8 text-center">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          No traffic statistics are available yet. Analyze an HTTP or HTTPS request to start populating metrics.
        </p>
        <button
          type="button"
          onClick={() => onNavigate('analyzer')}
          className="mt-4 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors"
        >
          Open Request Analyzer
        </button>
      </div>
    );
  }

  const maxTimelineTotal = Math.max(
    1,
    ...stats.timeline.map((b) => b.allowed + b.monitored + b.blocked)
  );
  const maxCategoryCount = Math.max(1, ...stats.categoryCounts.map((c) => c.count));
  const flaggedLogs = recentLogs.filter((l) => l.decision !== 'allow').slice(0, 6);
  const displayedRecent = flaggedLogs.length > 0 ? flaggedLogs : recentLogs.slice(0, 6);

  return (
    <div className="space-y-6">
      {/* Intro line */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Security overview
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Operating in{' '}
            <span className="font-medium text-slate-900 dark:text-slate-100">
              {policy.mode === 'prevention' ? 'Prevention mode (blocking threats)' : 'Monitor mode (observing only)'}
            </span>
            {' · '}
            {stats.activeRulesCount} of {stats.totalRulesCount} rules active
            {' · '}
            Threshold {policy.anomalyThreshold}
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('analyzer')}
          className="self-start sm:self-auto inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
        >
          Inspect a custom request
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      </div>

      {/* 4-Metric Row (Flat single-elevation) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Total inspected</p>
          <p className="mt-2 text-3xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {stats.totalRequests}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {stats.httpsCount} HTTPS · {stats.httpCount} HTTP
          </p>
        </div>

        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Blocked requests</p>
          <p className="mt-2 text-3xl font-semibold text-red-700 dark:text-red-400 font-mono tabular-nums">
            {stats.blockedCount}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {stats.blockRatePct}% of inspected traffic
          </p>
        </div>

        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Monitored events</p>
          <p className="mt-2 text-3xl font-semibold text-amber-700 dark:text-amber-400 font-mono tabular-nums">
            {stats.monitoredCount}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {stats.allowedCount} clean requests allowed
          </p>
        </div>

        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Mean inspection time</p>
          <p className="mt-2 text-3xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
            {stats.avgLatencyMs.toFixed(2)}
            <span className="text-base font-normal text-slate-500 dark:text-slate-400 ml-1">ms</span>
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            p95 latency {stats.p95LatencyMs.toFixed(2)} ms
          </p>
        </div>
      </div>

      {/* Main Split: Traffic Timeline + Category Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Stacked Traffic Timeline Chart */}
        <section className="lg:col-span-7 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-5">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Inspection activity (last 3 hours)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Distribution of allowed, monitored, and blocked HTTP/HTTPS requests
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-emerald-600" aria-hidden="true" />
                Allowed
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-amber-500" aria-hidden="true" />
                Monitored
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-xs bg-red-600" aria-hidden="true" />
                Blocked
              </span>
            </div>
          </div>

          <div className="flex-1 min-h-[210px] flex items-end justify-between gap-3 pt-4 pb-2 border-b border-slate-200 dark:border-slate-800">
            {stats.timeline.map((bucket) => {
              const total = bucket.allowed + bucket.monitored + bucket.blocked;
              const heightPct = total > 0 ? Math.max(8, Math.round((total / maxTimelineTotal) * 100)) : 0;
              const allowedPct = total > 0 ? (bucket.allowed / total) * 100 : 0;
              const monitoredPct = total > 0 ? (bucket.monitored / total) * 100 : 0;
              const blockedPct = total > 0 ? (bucket.blocked / total) * 100 : 0;
              return (
                <div key={bucket.label} className="flex-1 flex flex-col items-center h-full justify-end">
                  <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mb-1.5">
                    {total}
                  </span>
                  <div
                    className="w-full max-w-[54px] flex flex-col-reverse rounded-t overflow-hidden bg-slate-100 dark:bg-slate-800/70 transition-all"
                    style={{ height: total > 0 ? `${heightPct}%` : '4px' }}
                    title={`${bucket.label}: ${bucket.allowed} allowed, ${bucket.monitored} monitored, ${bucket.blocked} blocked`}
                  >
                    {bucket.allowed > 0 && (
                      <div className="w-full bg-emerald-600" style={{ height: `${allowedPct}%` }} />
                    )}
                    {bucket.monitored > 0 && (
                      <div className="w-full bg-amber-500" style={{ height: `${monitoredPct}%` }} />
                    )}
                    {bucket.blocked > 0 && (
                      <div className="w-full bg-red-600" style={{ height: `${blockedPct}%` }} />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="flex justify-between gap-3 pt-2.5">
            {stats.timeline.map((bucket) => (
              <span
                key={bucket.label}
                className="flex-1 text-center text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400"
              >
                {bucket.label}
              </span>
            ))}
          </div>
        </section>

        {/* Attack Categories */}
        <section className="lg:col-span-5 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col">
          <div className="flex items-center justify-between gap-2 mb-5">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Detections by category
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Primary threat family across flagged requests
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('rules')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              View rules
            </button>
          </div>

          <div className="space-y-4 flex-1 flex flex-col justify-center">
            {stats.categoryCounts.map((item) => {
              const widthPct = item.count > 0 ? Math.max(6, Math.round((item.count / maxCategoryCount) * 100)) : 0;
              return (
                <div key={item.category}>
                  <div className="flex items-baseline justify-between gap-2 text-sm mb-1.5">
                    <span className="font-medium text-slate-800 dark:text-slate-200">
                      {item.label}
                    </span>
                    <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {item.count} total · {item.blocked} blocked
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-blue-700 dark:bg-blue-500 transition-all"
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {/* Bottom Split: Recent Flagged Requests + Top Client IPs */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Recent Flagged Requests */}
        <section className="lg:col-span-8 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between gap-3 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Recent explainable decisions
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Select any row to inspect the rule, affected component, and plain-language reason
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              All logs
            </button>
          </div>

          {displayedRecent.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
              No requests have been recorded yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-6 whitespace-nowrap">Decision</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Request</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Rule / Cause</th>
                    <th className="py-2.5 px-6 text-right whitespace-nowrap">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                  {displayedRecent.map((log) => (
                    <tr
                      key={log.id}
                      onClick={() => onSelectLog(log)}
                      className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <td className="py-3 px-6 align-top">
                        <DecisionText decision={log.decision} />
                        <div className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400 mt-0.5">
                          HTTP {log.statusCode} · {log.scheme.toUpperCase()}
                        </div>
                      </td>
                      <td className="py-3 px-4 align-top max-w-xs">
                        <div className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                          {log.method} {formatHttpTarget(log.path, log.query)}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                          {log.clientIp}
                          {log.primaryComponent ? ` · field ${log.primaryComponent}` : ''}
                        </div>
                      </td>
                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <div className="text-xs font-mono font-medium text-slate-900 dark:text-slate-100">
                          {log.primaryRuleId || (log.reasonCode === 'ip_denylist' ? 'IP-DENY' : 'Clean')}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {log.primaryCategory
                            ? CATEGORY_SHORT_LABELS[log.primaryCategory]
                            : log.reasonCode === 'ip_denylist'
                              ? 'Access control'
                              : 'No threat'}
                        </div>
                      </td>
                      <td className="py-3 px-6 text-right align-top font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatRelativeTime(log.timestamp)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Top Client IPs */}
        <section className="lg:col-span-4 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Top source IPs
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Ranked by blocked and monitored hits
            </p>
          </div>
          {stats.topIps.length === 0 ? (
            <div className="p-6 text-sm text-slate-500 dark:text-slate-400">No source IP activity yet.</div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {stats.topIps.map((row) => (
                <div key={row.ip} className="px-6 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100 tabular-nums">
                      {row.ip}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {row.topReason}
                    </div>
                  </div>
                  <div className="text-right shrink-0 font-mono text-xs tabular-nums">
                    <div className="text-red-700 dark:text-red-400 font-medium">
                      {row.blocked} blocked
                    </div>
                    <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {row.total} total
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
