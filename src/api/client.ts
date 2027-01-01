import type {
  BenchmarkReport,
  DashboardStats,
  HttpRequestInput,
  HttpScheme,
  IpRule,
  IpRuleAction,
  PolicyConfig,
  RequestEvaluation,
  RequestLog,
  WafCategory,
  WafMode,
  WafRule,
} from '../shared/types';

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers ?? {}),
    },
    ...options,
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export const wafApi = {
  getStats: () => requestJson<{ stats: DashboardStats; policy: PolicyConfig }>('/api/stats'),

  getLogs: (params?: {
    search?: string;
    decision?: string;
    category?: string;
    scheme?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set('search', params.search);
    if (params?.decision && params.decision !== 'all') qs.set('decision', params.decision);
    if (params?.category && params.category !== 'all') qs.set('category', params.category);
    if (params?.scheme && params.scheme !== 'all') qs.set('scheme', params.scheme);
    if (params?.limit) qs.set('limit', String(params.limit));
    const query = qs.toString();
    return requestJson<{ total: number; logs: RequestLog[] }>(`/api/logs${query ? `?${query}` : ''}`);
  },

  clearLogs: () => requestJson<{ ok: boolean; total: number }>('/api/logs', { method: 'DELETE' }),

  analyzeStructured: (payload: {
    request: HttpRequestInput;
    saveLog: boolean;
    applyRateLimit?: boolean;
    overrideMode?: WafMode;
  }) =>
    requestJson<{ request: HttpRequestInput; evaluation: RequestEvaluation; log: RequestLog | null }>(
      '/api/analyze',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  analyzeRaw: (payload: {
    rawHttp: string;
    scheme: HttpScheme;
    clientIp?: string;
    saveLog: boolean;
    applyRateLimit?: boolean;
    overrideMode?: WafMode;
  }) =>
    requestJson<{ request: HttpRequestInput; evaluation: RequestEvaluation; log: RequestLog | null }>(
      '/api/analyze',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  getRules: () => requestJson<{ rules: WafRule[] }>('/api/rules'),

  createRule: (rule: {
    ruleId: string;
    name: string;
    category: WafCategory;
    description: string;
    pattern: string;
    flags: string;
    severity: number;
    weight: number;
    isGate: boolean;
    enabled: boolean;
    remediation: string;
  }) =>
    requestJson<{ rule: WafRule }>('/api/rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),

  updateRule: (id: string, patch: Partial<WafRule>) =>
    requestJson<{ rule: WafRule }>(`/api/rules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  deleteRule: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getPolicy: () => requestJson<{ policy: PolicyConfig; ipRules: IpRule[] }>('/api/policy'),

  updatePolicy: (patch: Partial<PolicyConfig>) =>
    requestJson<{ policy: PolicyConfig }>('/api/policy', {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  createIpRule: (payload: { cidr: string; action: IpRuleAction; reason: string }) =>
    requestJson<{ ipRule: IpRule }>('/api/ip-rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteIpRule: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/ip-rules/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getLatestBenchmark: () => requestJson<{ report: BenchmarkReport | null }>('/api/benchmark/latest'),

  runBenchmark: () =>
    requestJson<{ report: BenchmarkReport }>('/api/benchmark/run', { method: 'POST' }),

  resetDemoData: () =>
    requestJson<{ ok: boolean; stats: DashboardStats; policy: PolicyConfig }>('/api/reset', {
      method: 'POST',
    }),

  sendToSandbox: async (req: HttpRequestInput) => {
    const cleanPath = req.path.startsWith('/') ? req.path : `/${req.path}`;
    const url = `/api/sandbox${cleanPath}${req.query ? `?${req.query.replace(/^\?/, '')}` : ''}`;
    const safeHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
      const lower = k.toLowerCase();
      // Browsers forbid overriding certain restricted headers directly
      if (['host', 'content-length', 'connection', 'cookie', 'user-agent'].includes(lower)) continue;
      safeHeaders[k] = v;
    }
    if (req.contentType && !Object.keys(safeHeaders).some((k) => k.toLowerCase() === 'content-type')) {
      safeHeaders['Content-Type'] = req.contentType;
    }
    const res = await fetch(url, {
      method: req.method === 'HEAD' ? 'GET' : req.method,
      headers: safeHeaders,
      body: ['GET', 'HEAD', 'DELETE'].includes(req.method) ? undefined : req.body || undefined,
    });
    const payload = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, payload };
  },
};
