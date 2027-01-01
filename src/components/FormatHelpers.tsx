import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { WafCategory, WafDecision } from '../shared/types';

export const CATEGORY_SHORT_LABELS: Record<WafCategory, string> = {
  sqli: 'SQL Injection',
  xss: 'XSS',
  path_traversal: 'Path Traversal',
  cmd_injection: 'Command Injection',
};

export function severityLabel(severity: number): string {
  if (severity >= 6) return 'Critical';
  if (severity >= 5) return 'High';
  if (severity >= 4) return 'Medium';
  return 'Low';
}

export function formatTimeShort(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatRelativeTime(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return `${Math.floor(hr / 24)}d ago`;
}

export function formatHttpTarget(path: string, query: string): string {
  return query ? `${path}?${query}` : path;
}

export function DecisionText({ decision }: { decision: WafDecision }) {
  if (decision === 'block') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Blocked
      </span>
    );
  }
  if (decision === 'monitor') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        Monitored
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      Allowed
    </span>
  );
}
