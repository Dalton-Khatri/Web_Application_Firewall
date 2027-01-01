import express, { type Request, type Response } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import type {
  BenchmarkReport,
  DashboardStats,
  HttpRequestInput,
  IpRule,
  PolicyConfig,
  RequestLog,
  WafCategory,
  WafRule,
} from './src/shared/types.js';
import {
  CATEGORY_LABELS,
  evaluateRequest,
  isValidIpv4OrCidr,
  parseRawHttpRequest,
  runBenchmarkSuite,
  validateRulePattern,
} from './src/shared/wafEngine.js';
import {
  BENCHMARK_CORPUS,
  DEFAULT_POLICY,
  INITIAL_IP_RULES,
  INITIAL_RULES,
  SEED_TRAFFIC_INPUTS,
} from './src/shared/seedData.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(__dirname, 'data');
const STATE_FILE = path.resolve(DATA_DIR, 'waf-state.json');
const MAX_LOGS_STORED = 400;

interface PersistedState {
  policy: PolicyConfig;
  rules: WafRule[];
  ipRules: IpRule[];
  logs: RequestLog[];
  lastBenchmark: BenchmarkReport | null;
}

// Per-IP sliding-window rate limiter (auto-prunes expired timestamps)
const rateBuckets = new Map<string, number[]>();

function checkRateLimit(clientIp: string, policy: PolicyConfig) {
  const now = Date.now();
  const windowMs = Math.max(5, policy.rateLimitWindowSec) * 1000;
  const cutoff = now - windowMs;
  const existing = (rateBuckets.get(clientIp) || []).filter((ts) => ts > cutoff);
  existing.push(now);
  rateBuckets.set(clientIp, existing);

  // Opportunistic cleanup so the map stays small
  if (rateBuckets.size > 500) {
    for (const [ip, list] of rateBuckets.entries()) {
      const pruned = list.filter((ts) => ts > cutoff);
      if (pruned.length === 0) rateBuckets.delete(ip);
      else rateBuckets.set(ip, pruned);
    }
  }

  return {
    exceeded: existing.length > policy.rateLimitRequests,
    count: existing.length,
    limit: policy.rateLimitRequests,
    windowSec: policy.rateLimitWindowSec,
  };
}

function buildSeedState(): PersistedState {
  const rules = INITIAL_RULES.map((r) => ({ ...r }));
  const policy: PolicyConfig = { ...DEFAULT_POLICY };
  const ipRules = INITIAL_IP_RULES.map((ip) => ({ ...ip }));
  const now = Date.now();

  const logs: RequestLog[] = SEED_TRAFFIC_INPUTS.map((item, idx) => {
    const activePolicy = item.overrideMode ? { ...policy, mode: item.overrideMode } : policy;
    const evaluation = evaluateRequest(item.request, rules, activePolicy, ipRules);
    const ts = new Date(now - item.minutesAgo * 60_000).toISOString();
    return {
      id: `log-seed-${String(idx + 1).padStart(3, '0')}`,
      timestamp: ts,
      clientIp: item.request.clientIp,
      scheme: item.request.scheme,
      method: item.request.method,
      host: item.request.host,
      path: item.request.path,
      query: item.request.query,
      contentType: item.request.contentType || '',
      headers: item.request.headers,
      cookies: item.request.cookies,
      bodyPreview: (item.request.body || '').slice(0, 1200),
      tlsVersion: item.request.tlsVersion,
      source: 'seed' as const,
      statusCode: evaluation.statusCode,
      decision: evaluation.decision,
      mode: evaluation.mode,
      reasonCode: evaluation.reasonCode,
      totalScore: evaluation.totalScore,
      threshold: evaluation.threshold,
      gateTriggered: evaluation.gateTriggered,
      primaryRuleId: evaluation.primaryRuleId,
      primaryCategory: evaluation.primaryCategory,
      primaryComponent: evaluation.primaryComponent,
      primarySnippet: evaluation.primarySnippet,
      explanation: evaluation.explanation,
      matches: evaluation.matches,
      pipelineSteps: evaluation.pipelineSteps,
      normalizedFields: evaluation.normalizedFields,
      latencyMs: evaluation.latencyMs,
    };
  }).sort((a, b) => b.timestamp.localeCompare(a.timestamp));

  const lastBenchmark = runBenchmarkSuite(BENCHMARK_CORPUS, rules, policy);

  return { policy, rules, ipRules, logs, lastBenchmark };
}

function loadState(): PersistedState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(STATE_FILE, 'utf-8')) as PersistedState;
      if (parsed && parsed.policy && Array.isArray(parsed.rules) && Array.isArray(parsed.logs)) {
        return parsed;
      }
    }
  } catch (err) {
    console.warn('Could not read persisted WAF state, starting fresh:', err instanceof Error ? err.message : err);
  }
  const initial = buildSeedState();
  saveState(initial);
  return initial;
}

function saveState(next: PersistedState): void {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = `${STATE_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(next, null, 2), 'utf-8');
    fs.renameSync(tmp, STATE_FILE);
  } catch (err) {
    console.warn('Could not persist WAF state:', err instanceof Error ? err.message : err);
  }
}

let state: PersistedState = loadState();

function appendLog(log: RequestLog): void {
  state.logs.unshift(log);
  if (state.logs.length > MAX_LOGS_STORED) {
    state.logs = state.logs.slice(0, MAX_LOGS_STORED);
  }
  saveState(state);
}

function computeStats(): DashboardStats {
  const logs = state.logs;
  const totalRequests = logs.length;
  let allowedCount = 0;
  let monitoredCount = 0;
  let blockedCount = 0;
  let httpCount = 0;
  let httpsCount = 0;
  const latencies: number[] = [];

  const catMap: Record<WafCategory, { count: number; blocked: number; monitored: number }> = {
    sqli: { count: 0, blocked: 0, monitored: 0 },
    xss: { count: 0, blocked: 0, monitored: 0 },
    path_traversal: { count: 0, blocked: 0, monitored: 0 },
    cmd_injection: { count: 0, blocked: 0, monitored: 0 },
  };

  const ipMap = new Map<string, { total: number; blocked: number; monitored: number; reasons: Map<string, number> }>();
  const ruleMap = new Map<string, { ruleId: string; name: string; category: WafCategory; count: number; isGate: boolean }>();

  for (const log of logs) {
    if (log.decision === 'allow') allowedCount++;
    else if (log.decision === 'monitor') monitoredCount++;
    else blockedCount++;

    if (log.scheme === 'http') httpCount++;
    else httpsCount++;

    latencies.push(log.latencyMs);

    if (log.primaryCategory && catMap[log.primaryCategory]) {
      catMap[log.primaryCategory].count++;
      if (log.decision === 'block') catMap[log.primaryCategory].blocked++;
      if (log.decision === 'monitor') catMap[log.primaryCategory].monitored++;
    }

    let ipEntry = ipMap.get(log.clientIp);
    if (!ipEntry) {
      ipEntry = { total: 0, blocked: 0, monitored: 0, reasons: new Map() };
      ipMap.set(log.clientIp, ipEntry);
    }
    ipEntry.total++;
    if (log.decision === 'block') ipEntry.blocked++;
    if (log.decision === 'monitor') ipEntry.monitored++;
    const reasonLabel =
      log.reasonCode === 'ip_denylist'
        ? 'IP denylist'
        : log.reasonCode === 'rate_limited'
          ? 'Rate limit exceeded'
          : log.primaryCategory
            ? CATEGORY_LABELS[log.primaryCategory]
            : 'Clean traffic';
    ipEntry.reasons.set(reasonLabel, (ipEntry.reasons.get(reasonLabel) ?? 0) + 1);

    const seenRuleIds = new Set<string>();
    for (const m of log.matches) {
      if (seenRuleIds.has(m.ruleId)) continue;
      seenRuleIds.add(m.ruleId);
      const existing = ruleMap.get(m.ruleId);
      if (existing) existing.count++;
      else {
        ruleMap.set(m.ruleId, {
          ruleId: m.ruleId,
          name: m.name,
          category: m.category,
          count: 1,
          isGate: m.isGate,
        });
      }
    }
  }

  const sortedLat = [...latencies].sort((a, b) => a - b);
  const avgLatencyMs = latencies.length
    ? Number((latencies.reduce((s, v) => s + v, 0) / latencies.length).toFixed(2))
    : 0;
  const p95Idx = Math.min(sortedLat.length - 1, Math.max(0, Math.ceil(0.95 * sortedLat.length) - 1));
  const p95LatencyMs = sortedLat.length ? Number(sortedLat[p95Idx].toFixed(2)) : 0;

  // Build 6 chronological buckets across recent traffic window
  const bucketCount = 6;
  const now = Date.now();
  const windowMin = 180;
  const timeline = Array.from({ length: bucketCount }, (_, i) => {
    const startOffsetMin = windowMin - i * (windowMin / bucketCount);
    const endOffsetMin = startOffsetMin - windowMin / bucketCount;
    const label = endOffsetMin === 0 ? 'Now' : `-${endOffsetMin}m`;
    return {
      label,
      start: now - startOffsetMin * 60_000,
      end: now - endOffsetMin * 60_000,
      allowed: 0,
      monitored: 0,
      blocked: 0,
    };
  });

  for (const log of logs) {
    const ts = new Date(log.timestamp).getTime();
    let placed = false;
    for (const b of timeline) {
      if (ts >= b.start && ts <= b.end) {
        if (log.decision === 'allow') b.allowed++;
        else if (log.decision === 'monitor') b.monitored++;
        else b.blocked++;
        placed = true;
        break;
      }
    }
    if (!placed && ts >= timeline[timeline.length - 1].end) {
      const last = timeline[timeline.length - 1];
      if (log.decision === 'allow') last.allowed++;
      else if (log.decision === 'monitor') last.monitored++;
      else last.blocked++;
    }
  }

  const topIps = Array.from(ipMap.entries())
    .map(([ip, data]) => {
      const topReason =
        Array.from(data.reasons.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'Clean traffic';
      return {
        ip,
        total: data.total,
        blocked: data.blocked,
        monitored: data.monitored,
        topReason,
      };
    })
    .sort((a, b) => b.blocked - a.blocked || b.monitored - a.monitored || b.total - a.total)
    .slice(0, 6);

  const topRules = Array.from(ruleMap.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  const categoryCounts = (Object.keys(catMap) as WafCategory[]).map((cat) => ({
    category: cat,
    label: CATEGORY_LABELS[cat],
    count: catMap[cat].count,
    blocked: catMap[cat].blocked,
    monitored: catMap[cat].monitored,
  }));

  return {
    totalRequests,
    allowedCount,
    monitoredCount,
    blockedCount,
    blockRatePct: totalRequests ? Number(((blockedCount / totalRequests) * 100).toFixed(1)) : 0,
    avgLatencyMs,
    p95LatencyMs,
    httpCount,
    httpsCount,
    activeRulesCount: state.rules.filter((r) => r.enabled).length,
    totalRulesCount: state.rules.length,
    categoryCounts,
    topIps,
    topRules,
    timeline: timeline.map(({ label, allowed, monitored, blocked }) => ({
      label,
      allowed,
      monitored,
      blocked,
    })),
  };
}

function csvSafeCell(value: unknown): string {
  const str = String(value ?? '');
  // Neutralize spreadsheet formula injection characters
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

function sanitizeHeaderMap(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>).slice(0, 40)) {
    const key = String(k).trim().slice(0, 80);
    if (!key) continue;
    out[key] = String(v ?? '').slice(0, 1024);
  }
  return out;
}

const VALID_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const VALID_CATEGORIES = new Set<WafCategory>(['sqli', 'xss', 'path_traversal', 'cmd_injection']);

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '512kb' }));
app.use(express.urlencoded({ extended: false, limit: '256kb' }));

// Security response headers (keep iframe-compatible — no X-Frame-Options)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// --- API ROUTES ---

app.get('/api/health', (_req: Request, res: Response) => {
  res.json({
    ok: true,
    mode: state.policy.mode,
    activeRules: state.rules.filter((r) => r.enabled).length,
    totalLogs: state.logs.length,
  });
});

app.get('/api/stats', (_req: Request, res: Response) => {
  res.json({
    stats: computeStats(),
    policy: state.policy,
  });
});

app.get('/api/logs', (req: Request, res: Response) => {
  const search = String(req.query.search ?? '').trim().toLowerCase();
  const decision = String(req.query.decision ?? 'all').toLowerCase();
  const category = String(req.query.category ?? 'all').toLowerCase();
  const scheme = String(req.query.scheme ?? 'all').toLowerCase();
  const limit = Math.min(200, Math.max(1, Number(req.query.limit ?? 100) || 100));

  const filtered = state.logs.filter((log) => {
    if (decision !== 'all' && log.decision !== decision) return false;
    if (category !== 'all' && log.primaryCategory !== category) return false;
    if (scheme !== 'all' && log.scheme !== scheme) return false;
    if (search) {
      const hay = [
        log.path,
        log.query,
        log.host,
        log.clientIp,
        log.method,
        log.primaryRuleId ?? '',
        log.primaryComponent ?? '',
        log.explanation,
        log.primarySnippet ?? '',
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  res.json({
    total: filtered.length,
    logs: filtered.slice(0, limit),
  });
});

app.get('/api/logs/:id', (req: Request, res: Response) => {
  const found = state.logs.find((l) => l.id === req.params.id);
  if (!found) {
    res.status(404).json({ error: 'Request log not found.' });
    return;
  }
  res.json({ log: found });
});

app.delete('/api/logs', (_req: Request, res: Response) => {
  state.logs = [];
  saveState(state);
  res.json({ ok: true, total: 0 });
});

app.get('/api/export/logs.csv', (_req: Request, res: Response) => {
  const headers = [
    'id',
    'timestamp',
    'scheme',
    'method',
    'host',
    'path',
    'query',
    'clientIp',
    'decision',
    'statusCode',
    'mode',
    'totalScore',
    'threshold',
    'primaryRuleId',
    'primaryCategory',
    'primaryComponent',
    'latencyMs',
    'explanation',
  ];
  const rows = state.logs.map((log) =>
    headers.map((key) => csvSafeCell((log as unknown as Record<string, unknown>)[key])).join(',')
  );
  const csv = [headers.join(','), ...rows].join('\r\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="cleargate-waf-logs.csv"');
  res.send(csv);
});

app.post('/api/analyze', (req: Request, res: Response) => {
  const body = req.body as Record<string, unknown>;
  const saveLog = body?.saveLog !== false;
  const applyRateLimit = body?.applyRateLimit === true;
  let parsedRequest: HttpRequestInput | null = null;

  if (typeof body?.rawHttp === 'string' && body.rawHttp.trim()) {
    const schemeHint = body.scheme === 'http' ? 'http' : 'https';
    const clientIpHint = typeof body.clientIp === 'string' && body.clientIp.trim() ? body.clientIp.trim() : undefined;
    const parsed = parseRawHttpRequest(body.rawHttp, {
      scheme: schemeHint,
      clientIp: clientIpHint,
    });
    if (!parsed.ok) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    parsedRequest = parsed.request;
  } else if (body?.request && typeof body.request === 'object') {
    const r = body.request as Record<string, unknown>;
    const method = String(r.method ?? 'GET').toUpperCase();
    if (!VALID_METHODS.has(method)) {
      res.status(400).json({ error: `Unsupported HTTP method: ${method}` });
      return;
    }
    const scheme = r.scheme === 'http' ? 'http' : 'https';
    const rawPath = String(r.path ?? '/').slice(0, 2048);
    parsedRequest = {
      scheme,
      method,
      host: String(r.host ?? 'app.example.local').trim().slice(0, 255) || 'app.example.local',
      path: rawPath.startsWith('/') ? rawPath : `/${rawPath}`,
      query: String(r.query ?? '').replace(/^\?/, '').slice(0, 4096),
      headers: sanitizeHeaderMap(r.headers),
      cookies: sanitizeHeaderMap(r.cookies),
      body: typeof r.body === 'string' ? r.body.slice(0, 200_000) : '',
      contentType: typeof r.contentType === 'string' ? r.contentType.slice(0, 128) : '',
      clientIp: String(r.clientIp ?? '203.0.113.42').trim().slice(0, 64) || '203.0.113.42',
      tlsVersion: scheme === 'https' ? String(r.tlsVersion ?? 'TLSv1.3').slice(0, 24) : undefined,
    };
  }

  if (!parsedRequest) {
    res.status(400).json({ error: 'Provide either a structured HTTP request object or raw HTTP text.' });
    return;
  }

  const overrideMode: 'monitor' | 'prevention' | undefined =
    body?.overrideMode === 'monitor' || body?.overrideMode === 'prevention'
      ? body.overrideMode
      : undefined;
  const effectivePolicy: PolicyConfig = overrideMode
    ? { ...state.policy, mode: overrideMode }
    : state.policy;

  const rateLimitResult = applyRateLimit
    ? checkRateLimit(parsedRequest.clientIp, effectivePolicy)
    : undefined;

  const evaluation = evaluateRequest(
    parsedRequest,
    state.rules,
    effectivePolicy,
    state.ipRules,
    { rateLimitResult }
  );

  let savedLog: RequestLog | null = null;
  if (saveLog) {
    savedLog = {
      id: `log-${crypto.randomBytes(5).toString('hex')}`,
      timestamp: new Date().toISOString(),
      clientIp: parsedRequest.clientIp,
      scheme: parsedRequest.scheme,
      method: parsedRequest.method,
      host: parsedRequest.host,
      path: parsedRequest.path,
      query: parsedRequest.query,
      contentType: parsedRequest.contentType || '',
      headers: parsedRequest.headers,
      cookies: parsedRequest.cookies,
      bodyPreview: (parsedRequest.body || '').slice(0, 1200),
      tlsVersion: parsedRequest.tlsVersion,
      source: 'analyzer',
      statusCode: evaluation.statusCode,
      decision: evaluation.decision,
      mode: evaluation.mode,
      reasonCode: evaluation.reasonCode,
      totalScore: evaluation.totalScore,
      threshold: evaluation.threshold,
      gateTriggered: evaluation.gateTriggered,
      primaryRuleId: evaluation.primaryRuleId,
      primaryCategory: evaluation.primaryCategory,
      primaryComponent: evaluation.primaryComponent,
      primarySnippet: evaluation.primarySnippet,
      explanation: evaluation.explanation,
      matches: evaluation.matches,
      pipelineSteps: evaluation.pipelineSteps,
      normalizedFields: evaluation.normalizedFields,
      latencyMs: evaluation.latencyMs,
    };
    appendLog(savedLog);
  }

  res.json({
    request: parsedRequest,
    evaluation,
    log: savedLog,
  });
});

// Safe live local sandbox endpoint proving real Express HTTP interception
app.all('/api/sandbox/*', (req: Request, res: Response) => {
  const clientIp =
    (typeof req.headers['x-forwarded-for'] === 'string'
      ? req.headers['x-forwarded-for'].split(',')[0].trim()
      : '') ||
    req.socket.remoteAddress?.replace(/^::ffff:/, '') ||
    '127.0.0.1';

  const rawHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    rawHeaders[k] = Array.isArray(v) ? v.join('; ') : String(v ?? '');
  }

  const queryIndex = req.originalUrl.indexOf('?');
  const rawQuery = queryIndex >= 0 ? req.originalUrl.slice(queryIndex + 1) : '';
  const bodyStr =
    typeof req.body === 'string'
      ? req.body
      : req.body && Object.keys(req.body).length > 0
        ? JSON.stringify(req.body)
        : '';

  const scheme = req.headers['x-forwarded-proto'] === 'https' || req.secure ? 'https' : 'http';
  const httpInput: HttpRequestInput = {
    scheme,
    method: req.method,
    host: String(req.headers.host || 'localhost:3000'),
    path: req.path,
    query: rawQuery,
    headers: rawHeaders,
    cookies: {},
    body: bodyStr,
    contentType: String(req.headers['content-type'] || ''),
    clientIp,
    tlsVersion: scheme === 'https' ? 'TLSv1.3' : undefined,
  };

  const rl = checkRateLimit(clientIp, state.policy);
  const evaluation = evaluateRequest(httpInput, state.rules, state.policy, state.ipRules, {
    rateLimitResult: rl,
  });

  const logEntry: RequestLog = {
    id: `log-${crypto.randomBytes(5).toString('hex')}`,
    timestamp: new Date().toISOString(),
    clientIp,
    scheme,
    method: req.method,
    host: httpInput.host,
    path: req.path,
    query: rawQuery,
    contentType: httpInput.contentType || '',
    headers: sanitizeHeaderMap(rawHeaders),
    cookies: {},
    bodyPreview: bodyStr.slice(0, 1200),
    tlsVersion: httpInput.tlsVersion,
    source: 'sandbox',
    statusCode: evaluation.statusCode,
    decision: evaluation.decision,
    mode: evaluation.mode,
    reasonCode: evaluation.reasonCode,
    totalScore: evaluation.totalScore,
    threshold: evaluation.threshold,
    gateTriggered: evaluation.gateTriggered,
    primaryRuleId: evaluation.primaryRuleId,
    primaryCategory: evaluation.primaryCategory,
    primaryComponent: evaluation.primaryComponent,
    primarySnippet: evaluation.primarySnippet,
    explanation: evaluation.explanation,
    matches: evaluation.matches,
    pipelineSteps: evaluation.pipelineSteps,
    normalizedFields: evaluation.normalizedFields,
    latencyMs: evaluation.latencyMs,
  };
  appendLog(logEntry);

  if (evaluation.decision === 'block') {
    res.status(evaluation.statusCode).json({
      blocked: true,
      requestId: logEntry.id,
      ruleId: evaluation.primaryRuleId,
      message: 'Request blocked by ClearGate WAF.',
      explanation: evaluation.explanation,
    });
    return;
  }

  res.status(200).json({
    blocked: false,
    decision: evaluation.decision,
    requestId: logEntry.id,
    upstream: 'ClearGate Demo Sandbox Target',
    message:
      evaluation.decision === 'monitor'
        ? 'Request matched a rule, logged in Monitor mode, and forwarded to the demo target.'
        : 'Request passed WAF inspection and reached the demo target.',
    explanation: evaluation.explanation,
  });
});

// --- RULES CRUD ---

app.get('/api/rules', (_req: Request, res: Response) => {
  res.json({ rules: state.rules });
});

app.post('/api/rules', (req: Request, res: Response) => {
  const b = req.body as Record<string, unknown>;
  const ruleId = String(b?.ruleId ?? '').trim().toUpperCase().slice(0, 24);
  const name = String(b?.name ?? '').trim().slice(0, 80);
  const category = String(b?.category ?? '') as WafCategory;
  const description = String(b?.description ?? '').trim().slice(0, 400);
  const pattern = String(b?.pattern ?? '');
  const flags = String(b?.flags ?? 'i').slice(0, 4) || 'i';
  const severity = Math.min(6, Math.max(1, Math.round(Number(b?.severity ?? 4))));
  const weight = Math.min(10, Math.max(1, Math.round(Number(b?.weight ?? severity))));
  const isGate = Boolean(b?.isGate);
  const enabled = b?.enabled !== false;
  const remediation = String(b?.remediation ?? 'Validate untrusted input and apply context-aware encoding.').trim().slice(0, 300);

  if (!ruleId || !/^[A-Z0-9_-]{3,24}$/.test(ruleId)) {
    res.status(400).json({ error: 'Rule ID must be 3–24 uppercase letters, numbers, dashes, or underscores (e.g. SQLI-009).' });
    return;
  }
  if (state.rules.some((r) => r.ruleId === ruleId)) {
    res.status(400).json({ error: `Rule ID ${ruleId} already exists.` });
    return;
  }
  if (!name) {
    res.status(400).json({ error: 'Rule name is required.' });
    return;
  }
  if (!VALID_CATEGORIES.has(category)) {
    res.status(400).json({ error: 'Choose a valid attack category.' });
    return;
  }
  const regexCheck = validateRulePattern(pattern, flags);
  if (!regexCheck.valid) {
    res.status(400).json({ error: regexCheck.error || 'Invalid regex pattern.' });
    return;
  }

  const newRule: WafRule = {
    id: `r-custom-${crypto.randomBytes(4).toString('hex')}`,
    ruleId,
    name,
    category,
    description: description || `Custom ${CATEGORY_LABELS[category]} detection signature.`,
    pattern,
    flags,
    severity,
    weight,
    isGate,
    enabled,
    remediation,
    isCustom: true,
    updatedAt: new Date().toISOString(),
  };

  state.rules.push(newRule);
  saveState(state);
  res.status(201).json({ rule: newRule });
});

app.patch('/api/rules/:id', (req: Request, res: Response) => {
  const idx = state.rules.findIndex((r) => r.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Rule not found.' });
    return;
  }
  const current = state.rules[idx];
  const b = req.body as Record<string, unknown>;

  const nextPattern = typeof b.pattern === 'string' ? b.pattern : current.pattern;
  const nextFlags = typeof b.flags === 'string' ? b.flags : current.flags;
  if (typeof b.pattern === 'string' || typeof b.flags === 'string') {
    const check = validateRulePattern(nextPattern, nextFlags);
    if (!check.valid) {
      res.status(400).json({ error: check.error || 'Invalid regex pattern.' });
      return;
    }
  }

  const nextCategory =
    typeof b.category === 'string' && VALID_CATEGORIES.has(b.category as WafCategory)
      ? (b.category as WafCategory)
      : current.category;

  const updated: WafRule = {
    ...current,
    name: typeof b.name === 'string' && b.name.trim() ? b.name.trim().slice(0, 80) : current.name,
    category: nextCategory,
    description: typeof b.description === 'string' ? b.description.trim().slice(0, 400) : current.description,
    pattern: nextPattern,
    flags: nextFlags,
    severity:
      b.severity !== undefined ? Math.min(6, Math.max(1, Math.round(Number(b.severity)))) : current.severity,
    weight:
      b.weight !== undefined ? Math.min(10, Math.max(1, Math.round(Number(b.weight)))) : current.weight,
    isGate: typeof b.isGate === 'boolean' ? b.isGate : current.isGate,
    enabled: typeof b.enabled === 'boolean' ? b.enabled : current.enabled,
    remediation: typeof b.remediation === 'string' ? b.remediation.trim().slice(0, 300) : current.remediation,
    updatedAt: new Date().toISOString(),
  };

  state.rules[idx] = updated;
  saveState(state);
  res.json({ rule: updated });
});

app.delete('/api/rules/:id', (req: Request, res: Response) => {
  const idx = state.rules.findIndex((r) => r.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Rule not found.' });
    return;
  }
  const [removed] = state.rules.splice(idx, 1);
  saveState(state);
  res.json({ ok: true, removedId: removed.id });
});

// --- POLICY & IP RULES ---

app.get('/api/policy', (_req: Request, res: Response) => {
  res.json({ policy: state.policy, ipRules: state.ipRules });
});

app.patch('/api/policy', (req: Request, res: Response) => {
  const b = req.body as Record<string, unknown>;
  const next: PolicyConfig = {
    mode:
      b.mode === 'monitor' || b.mode === 'prevention' ? b.mode : state.policy.mode,
    anomalyThreshold:
      b.anomalyThreshold !== undefined
        ? Math.min(20, Math.max(1, Math.round(Number(b.anomalyThreshold))))
        : state.policy.anomalyThreshold,
    rateLimitRequests:
      b.rateLimitRequests !== undefined
        ? Math.min(1000, Math.max(5, Math.round(Number(b.rateLimitRequests))))
        : state.policy.rateLimitRequests,
    rateLimitWindowSec:
      b.rateLimitWindowSec !== undefined
        ? Math.min(3600, Math.max(5, Math.round(Number(b.rateLimitWindowSec))))
        : state.policy.rateLimitWindowSec,
    maxBodyBytes:
      b.maxBodyBytes !== undefined
        ? Math.min(524_288, Math.max(512, Math.round(Number(b.maxBodyBytes))))
        : state.policy.maxBodyBytes,
    maxDecodePasses:
      b.maxDecodePasses !== undefined
        ? Math.min(6, Math.max(1, Math.round(Number(b.maxDecodePasses))))
        : state.policy.maxDecodePasses,
    updatedAt: new Date().toISOString(),
  };
  state.policy = next;
  saveState(state);
  res.json({ policy: state.policy });
});

app.post('/api/ip-rules', (req: Request, res: Response) => {
  const b = req.body as Record<string, unknown>;
  const cidrRaw = String(b?.cidr ?? '').trim();
  const action = b?.action === 'allow' ? 'allow' : b?.action === 'deny' ? 'deny' : null;
  const reason = String(b?.reason ?? '').trim().slice(0, 200);

  if (!isValidIpv4OrCidr(cidrRaw)) {
    res.status(400).json({ error: 'Enter a valid IPv4 address or CIDR range (e.g. 203.0.113.10 or 10.0.0.0/24).' });
    return;
  }
  if (!action) {
    res.status(400).json({ error: 'Action must be "allow" or "deny".' });
    return;
  }
  const normalizedCidr = cidrRaw.includes('/') ? cidrRaw : `${cidrRaw}/32`;
  if (state.ipRules.some((r) => r.cidr === normalizedCidr && r.action === action)) {
    res.status(400).json({ error: `An ${action} entry for ${normalizedCidr} already exists.` });
    return;
  }

  const entry: IpRule = {
    id: `ip-${crypto.randomBytes(4).toString('hex')}`,
    cidr: normalizedCidr,
    action,
    reason: reason || (action === 'allow' ? 'Trusted source' : 'Blocked source'),
    createdAt: new Date().toISOString(),
  };
  state.ipRules.unshift(entry);
  saveState(state);
  res.status(201).json({ ipRule: entry });
});

app.delete('/api/ip-rules/:id', (req: Request, res: Response) => {
  const idx = state.ipRules.findIndex((r) => r.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'IP rule not found.' });
    return;
  }
  state.ipRules.splice(idx, 1);
  saveState(state);
  res.json({ ok: true });
});

// --- BENCHMARK ---

app.get('/api/benchmark/latest', (_req: Request, res: Response) => {
  res.json({ report: state.lastBenchmark });
});

app.post('/api/benchmark/run', (_req: Request, res: Response) => {
  const report = runBenchmarkSuite(BENCHMARK_CORPUS, state.rules, state.policy);
  state.lastBenchmark = report;
  saveState(state);
  res.json({ report });
});

app.post('/api/reset', (_req: Request, res: Response) => {
  rateBuckets.clear();
  state = buildSeedState();
  saveState(state);
  res.json({ ok: true, stats: computeStats(), policy: state.policy });
});

// --- FRONTEND STATIC / VITE MIDDLEWARE ---

async function start() {
  const isProd = process.env.NODE_ENV === 'production' || fs.existsSync(path.resolve(__dirname, 'dist/index.html'));

  if (process.env.NODE_ENV === 'production') {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'dist/index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  // Note: avoid unused var warning if checking isProd
  void isProd;

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ClearGate WAF running on http://0.0.0.0:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start ClearGate WAF server:', err);
  process.exit(1);
});
