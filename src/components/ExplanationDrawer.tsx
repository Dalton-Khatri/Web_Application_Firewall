import { useEffect } from 'react';
import { ArrowRight, CheckCircle2, MinusCircle, ShieldAlert, AlertTriangle, X } from 'lucide-react';
import type { HttpRequestInput, RequestLog } from '../shared/types';
import { CATEGORY_SHORT_LABELS, DecisionText, formatTimeShort, severityLabel } from './FormatHelpers';

interface ExplanationDrawerProps {
  log: RequestLog | null;
  onClose: () => void;
  onOpenInAnalyzer: (req: HttpRequestInput) => void;
}

export function ExplanationDrawer({ log, onClose, onOpenInAnalyzer }: ExplanationDrawerProps) {
  useEffect(() => {
    if (!log) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [log, onClose]);

  if (!log) return null;

  const fullTarget = log.query ? `${log.path}?${log.query}` : log.path;
  const scorePct = Math.min(100, log.threshold > 0 ? Math.round((log.totalScore / log.threshold) * 100) : 0);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-950/35 dark:bg-slate-950/65"
      role="dialog"
      aria-modal="true"
      aria-labelledby="explanation-drawer-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl h-full bg-white dark:bg-[#0F172A] border-l border-slate-200 dark:border-slate-800 flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-5 border-b border-slate-200 dark:border-slate-800 shrink-0">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 mb-1.5">
              <DecisionText decision={log.decision} />
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
              <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400">
                HTTP {log.statusCode}
              </span>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
              <span className="text-xs uppercase font-mono text-slate-600 dark:text-slate-400">
                {log.scheme}
              </span>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {formatTimeShort(log.timestamp)}
              </span>
            </div>
            <h2
              id="explanation-drawer-title"
              className="text-base font-semibold text-slate-900 dark:text-slate-100 font-mono break-all"
            >
              {log.method} {fullTarget}
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Host {log.host} · Source {log.clientIp} · Mode {log.mode === 'prevention' ? 'Prevention' : 'Monitor'} · {log.latencyMs.toFixed(2)} ms
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close explanation drawer"
            className="p-2 rounded-md text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto px-6 py-6 space-y-7">
          {/* Plain-language explanation */}
          <section>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">
              Why this decision was made
            </h3>
            <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              {log.explanation}
            </p>

            {/* Score bar */}
            <div className="mt-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400 mb-1.5 tabular-nums font-mono">
                <span>Anomaly score: {log.totalScore} / threshold {log.threshold}</span>
                <span>{log.gateTriggered ? 'Gate rule hit' : `${scorePct}% of threshold`}</span>
              </div>
              <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full transition-all ${
                    log.decision === 'block'
                      ? 'bg-red-600'
                      : log.decision === 'monitor'
                        ? 'bg-amber-500'
                        : 'bg-emerald-600'
                  }`}
                  style={{ width: `${log.gateTriggered ? 100 : Math.max(log.totalScore > 0 ? 8 : 0, scorePct)}%` }}
                />
              </div>
            </div>
          </section>

          {/* Matched rules evidence */}
          {log.matches.length > 0 && (
            <section>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
                Triggered rules ({log.matches.length})
              </h3>
              <div className="border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-200 dark:divide-slate-800">
                {log.matches.map((match, i) => (
                  <div key={`${match.ruleId}-${match.component}-${i}`} className="p-4 space-y-2.5">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div>
                        <span className="font-mono text-xs font-semibold text-blue-700 dark:text-blue-400 mr-2">
                          {match.ruleId}
                        </span>
                        <span className="text-sm font-medium text-slate-900 dark:text-slate-100">
                          {match.name}
                        </span>
                      </div>
                      <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                        {CATEGORY_SHORT_LABELS[match.category]} · {severityLabel(match.severity)} · Weight {match.weight}
                        {match.isGate ? ' · Gate' : ''}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                      {match.description}
                    </p>
                    <div className="grid grid-cols-1 gap-2 pt-1 text-xs">
                      <div className="flex flex-wrap gap-x-2">
                        <span className="text-slate-500 dark:text-slate-400">Affected field:</span>
                        <span className="font-mono text-slate-900 dark:text-slate-100">{match.component}</span>
                        {match.decodePasses > 0 && (
                          <span className="text-amber-700 dark:text-amber-400">
                            · {match.decodePasses} decode {match.decodePasses === 1 ? 'pass' : 'passes'}
                          </span>
                        )}
                      </div>
                      <div>
                        <span className="text-slate-500 dark:text-slate-400 block mb-1">Matched value (escaped text):</span>
                        <code className="block font-mono text-xs bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded px-3 py-2 text-slate-800 dark:text-slate-200 break-all whitespace-pre-wrap">
                          {match.rawSnippet}
                        </code>
                      </div>
                      {match.normalizedSnippet !== match.rawSnippet && (
                        <div>
                          <span className="text-slate-500 dark:text-slate-400 block mb-1">After normalization:</span>
                          <code className="block font-mono text-xs bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded px-3 py-2 text-slate-800 dark:text-slate-200 break-all whitespace-pre-wrap">
                            {match.normalizedSnippet}
                          </code>
                        </div>
                      )}
                      <p className="text-xs text-slate-600 dark:text-slate-400 pt-1">
                        <span className="font-medium text-slate-800 dark:text-slate-200">Fix guidance: </span>
                        {match.remediation}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Pipeline trace */}
          {log.pipelineSteps.length > 0 && (
            <section>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
                Inspection pipeline
              </h3>
              <ol className="space-y-2">
                {log.pipelineSteps.map((step) => (
                  <li
                    key={step.step}
                    className="flex items-start gap-3 py-2 border-b border-slate-100 dark:border-slate-800/80 last:border-b-0"
                  >
                    {step.status === 'block' ? (
                      <ShieldAlert className="w-4 h-4 text-red-600 dark:text-red-400 mt-0.5 shrink-0" aria-hidden="true" />
                    ) : step.status === 'warn' ? (
                      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" aria-hidden="true" />
                    ) : step.status === 'skipped' ? (
                      <MinusCircle className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" aria-hidden="true" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" aria-hidden="true" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-baseline justify-between gap-x-2">
                        <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                          {step.step}. {step.name}
                        </span>
                        <span className="text-xs font-mono text-slate-600 dark:text-slate-400">
                          {step.summary}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 break-words">
                        {step.detail}
                      </p>
                    </div>
                  </li>
                ))}
              </ol>
            </section>
          )}

          {/* Request headers / body snapshot */}
          <section>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2">
              Captured request metadata
            </h3>
            <pre className="font-mono text-xs bg-slate-50 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 text-slate-700 dark:text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">
              {[
                `${log.method} ${fullTarget} HTTP/1.1`,
                `Host: ${log.host}`,
                log.tlsVersion ? `Scheme: ${log.scheme.toUpperCase()} (${log.tlsVersion})` : `Scheme: ${log.scheme.toUpperCase()}`,
                ...Object.entries(log.headers || {}).map(([k, v]) => `${k}: ${v}`),
                ...(Object.keys(log.cookies || {}).length > 0
                  ? [`Cookie: ${Object.entries(log.cookies).map(([k, v]) => `${k}=${v}`).join('; ')}`]
                  : []),
                ...(log.bodyPreview ? ['', log.bodyPreview] : []),
              ].join('\n')}
            </pre>
          </section>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between gap-3 px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 shrink-0">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            Close
          </button>
          <button
            type="button"
            onClick={() =>
              onOpenInAnalyzer({
                scheme: log.scheme,
                method: log.method,
                host: log.host,
                path: log.path,
                query: log.query,
                headers: log.headers || {},
                cookies: log.cookies || {},
                body: log.bodyPreview || '',
                contentType: log.contentType || '',
                clientIp: log.clientIp,
                tlsVersion: log.tlsVersion,
              })
            }
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            Open in Analyzer
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
