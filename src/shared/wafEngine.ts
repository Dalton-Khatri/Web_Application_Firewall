import type {
  BenchmarkCase,
  BenchmarkCaseResult,
  BenchmarkReport,
  ExtractedField,
  HttpRequestInput,
  HttpScheme,
  IpRule,
  NormalizationResult,
  PipelineStep,
  PolicyConfig,
  RequestEvaluation,
  RuleMatch,
  WafCategory,
  WafDecision,
  WafRule,
} from './types';

export const CATEGORY_LABELS: Record<WafCategory, string> = {
  sqli: 'SQL Injection',
  xss: 'Cross-Site Scripting',
  path_traversal: 'Path Traversal',
  cmd_injection: 'Command Injection',
};

const MAX_FIELD_INSPECT_LENGTH = 8192;
const SNIPPET_MAX_LENGTH = 180;

const HTML_ENTITIES: Record<string, string> = {
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#34;': '"',
  '&apos;': "'",
  '&#39;': "'",
  '&amp;': '&',
  '&#x2f;': '/',
  '&#47;': '/',
  '&#x5c;': '\\',
  '&#92;': '\\',
};

function safeDecodeURIComponent(value: string): string {
  // Replace '+' with space only for query-style sequences if percent-safe,
  // and handle malformed percent sequences gracefully without throwing.
  try {
    return decodeURIComponent(value);
  } catch {
    return value.replace(/%([0-9a-fA-F]{2})/g, (_, hex) =>
      String.fromCharCode(parseInt(hex, 16))
    );
  }
}

function decodeHtmlEntities(value: string): string {
  let out = value.replace(/&#x([0-9a-fA-F]{1,6});?/gi, (_, hex) => {
    const code = parseInt(hex, 16);
    return Number.isFinite(code) && code > 0 && code <= 0x10ffff
      ? String.fromCodePoint(code)
      : _;
  });
  out = out.replace(/&#([0-9]{1,7});?/g, (_, dec) => {
    const code = parseInt(dec, 10);
    return Number.isFinite(code) && code > 0 && code <= 0x10ffff
      ? String.fromCodePoint(code)
      : _;
  });
  out = out.replace(/&(lt|gt|quot|apos|amp);/gi, (match) => {
    const key = match.toLowerCase();
    return HTML_ENTITIES[key] ?? match;
  });
  return out;
}

function decodeEscapeSequences(value: string): string {
  let out = value.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );
  out = out.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );
  return out;
}

/**
 * Multi-pass canonicalizer inspired by PyWAF and SecureProxy.
 * Preserves the original raw string while stripping encoding tricks
 * (double URL encoding, HTML entities, unicode escapes, SQL inline comments,
 * null bytes, and redundant whitespace).
 */
export function canonicalizeValue(
  rawInput: string,
  maxDecodePasses = 5
): NormalizationResult {
  const capped = rawInput.slice(0, MAX_FIELD_INSPECT_LENGTH);
  const transformations: string[] = [];
  let current = capped;
  let decodePasses = 0;

  // Bounded iterative URL decoding catches double/triple encoding like %2527
  for (let i = 0; i < Math.max(1, Math.min(maxDecodePasses, 6)); i++) {
    const decoded = safeDecodeURIComponent(current.replace(/\+/g, ' '));
    if (decoded === current) break;
    current = decoded;
    decodePasses++;
  }
  if (decodePasses > 0) {
    transformations.push(
      decodePasses === 1 ? 'URL decoded (1 pass)' : `URL decoded (${decodePasses} passes)`
    );
  }

  const afterHtml = decodeHtmlEntities(current);
  if (afterHtml !== current) {
    current = afterHtml;
    transformations.push('HTML entities decoded');
  }

  const afterEscapes = decodeEscapeSequences(current);
  if (afterEscapes !== current) {
    current = afterEscapes;
    transformations.push('Hex/Unicode escapes decoded');
  }

  // Re-run one final URL decode pass in case entities hid percent codes
  const secondUrlCheck = safeDecodeURIComponent(current);
  if (secondUrlCheck !== current) {
    current = secondUrlCheck;
    decodePasses++;
    transformations.push('Nested URL encoding decoded');
  }

  const afterNull = current.replace(/\0/g, '');
  if (afterNull !== current) {
    current = afterNull;
    transformations.push('Null bytes removed');
  }

  // Replace inline SQL comments (e.g. UNI/**/ON -> UNION) safely
  const afterComments = current.replace(/\/\*[\s\S]*?\*\//g, '');
  if (afterComments !== current) {
    current = afterComments;
    transformations.push('Inline SQL comments stripped');
  }

  // Collapse mixed whitespace so "UNION   SELECT" matches cleanly
  const afterWhitespace = current.replace(/\s+/g, ' ').trim();
  if (afterWhitespace !== current && afterWhitespace.length > 0) {
    current = afterWhitespace;
    transformations.push('Whitespace collapsed');
  }

  const lowered = current.toLowerCase();
  if (lowered !== current) {
    current = lowered;
    transformations.push('Lowercased');
  }

  return {
    raw: capped,
    normalized: current,
    decodePasses,
    transformations,
    changed: current !== capped.trim().toLowerCase() || decodePasses > 0 || transformations.some((t) => t !== 'Lowercased'),
  };
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

export function isValidIpv4OrCidr(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  const parts = trimmed.split('/');
  if (parts.length > 2) return false;
  if (!isValidIpv4(parts[0])) return false;
  if (parts.length === 2) {
    if (!/^\d{1,2}$/.test(parts[1])) return false;
    const mask = Number(parts[1]);
    return mask >= 0 && mask <= 32;
  }
  return true;
}

function ipv4ToInt(ip: string): number {
  const [a, b, c, d] = ip.trim().split('.').map(Number);
  return (((a << 24) >>> 0) + ((b << 16) >>> 0) + ((c << 8) >>> 0) + (d >>> 0)) >>> 0;
}

export function matchesIpCidr(clientIp: string, cidr: string): boolean {
  const ip = clientIp.trim().replace(/^::ffff:/, '');
  if (!isValidIpv4(ip) || !isValidIpv4OrCidr(cidr)) return false;
  const [network, prefixStr] = cidr.trim().split('/');
  const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(network) & mask);
}

/**
 * Validates regex patterns before saving or running to prevent crashes
 * and basic catastrophic backtracking patterns.
 */
export function validateRulePattern(pattern: string, flags = 'i'): { valid: boolean; error?: string } {
  if (!pattern || !pattern.trim()) {
    return { valid: false, error: 'Regex pattern cannot be empty.' };
  }
  if (pattern.length > 500) {
    return { valid: false, error: 'Regex pattern must be 500 characters or fewer.' };
  }
  if (!/^[gimsuy]*$/.test(flags)) {
    return { valid: false, error: 'Regex flags contain unsupported characters.' };
  }
  // Reject obvious nested quantifiers such as (a+)+ or (.*)*
  if (/\((?:[^()]*[+*])\s*\)[+*{]/.test(pattern)) {
    return {
      valid: false,
      error: 'Pattern contains nested quantifiers that could cause slow regex matching.',
    };
  }
  try {
    new RegExp(pattern, flags.replace('g', ''));
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid regular expression syntax.',
    };
  }
}

export function parseQueryString(query: string): Array<[string, string]> {
  const cleaned = query.trim().replace(/^\?/, '');
  if (!cleaned) return [];
  return cleaned
    .split('&')
    .filter(Boolean)
    .map((pair) => {
      const idx = pair.indexOf('=');
      if (idx === -1) return [safeDecodeURIComponent(pair), ''];
      return [
        safeDecodeURIComponent(pair.slice(0, idx)),
        pair.slice(idx + 1), // keep raw encoded value so normalization counts passes accurately
      ];
    });
}

function flattenJsonFields(
  value: unknown,
  prefix: string,
  out: ExtractedField[],
  depth = 0
): void {
  if (depth > 5 || out.length > 120) return;
  if (value === null || value === undefined) return;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    out.push({
      component: prefix,
      location: 'body',
      rawValue: String(value),
    });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => flattenJsonFields(item, `${prefix}[${idx}]`, out, depth + 1));
    return;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const next = prefix ? `${prefix}.${k}` : k;
      flattenJsonFields(v, next, out, depth + 1);
    }
  }
}

export function extractRequestFields(req: HttpRequestInput): ExtractedField[] {
  const fields: ExtractedField[] = [];

  if (req.path) {
    fields.push({ component: 'path', location: 'path', rawValue: req.path });
  }

  for (const [k, v] of parseQueryString(req.query || '')) {
    fields.push({
      component: `query.${k || 'param'}`,
      location: 'query',
      rawValue: v,
    });
    // Also inspect parameter keys (attackers sometimes inject into keys)
    if (k.length > 2) {
      fields.push({
        component: `query.key(${k.slice(0, 24)})`,
        location: 'query',
        rawValue: k,
      });
    }
  }

  const skipHeaders = new Set(['content-length', 'connection', 'accept-encoding', 'host']);
  for (const [rawKey, rawVal] of Object.entries(req.headers || {})) {
    const key = rawKey.toLowerCase().trim();
    if (!key || skipHeaders.has(key)) continue;
    if (key === 'cookie') {
      // Parsed explicitly below too
      continue;
    }
    fields.push({
      component: `header.${key}`,
      location: 'header',
      rawValue: String(rawVal ?? ''),
    });
  }

  // Merge cookies from both headers.cookie and req.cookies
  const mergedCookies: Record<string, string> = { ...(req.cookies || {}) };
  const cookieHeader = Object.entries(req.headers || {}).find(
    ([k]) => k.toLowerCase() === 'cookie'
  )?.[1];
  if (cookieHeader) {
    for (const segment of cookieHeader.split(';')) {
      const idx = segment.indexOf('=');
      if (idx > 0) {
        const ck = segment.slice(0, idx).trim();
        const cv = segment.slice(idx + 1).trim();
        if (!(ck in mergedCookies)) mergedCookies[ck] = cv;
      }
    }
  }

  for (const [k, v] of Object.entries(mergedCookies)) {
    fields.push({
      component: `cookie.${k}`,
      location: 'cookie',
      rawValue: String(v ?? ''),
    });
  }

  const body = (req.body || '').trim();
  if (body) {
    const ct = (
      req.contentType ||
      Object.entries(req.headers || {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ||
      ''
    ).toLowerCase();

    let parsed = false;
    if (ct.includes('json') || body.startsWith('{') || body.startsWith('[')) {
      try {
        const obj = JSON.parse(body);
        flattenJsonFields(obj, 'body', fields);
        parsed = true;
      } catch {
        // Fall through to raw inspection
      }
    }
    if (!parsed && ct.includes('x-www-form-urlencoded')) {
      for (const [k, v] of parseQueryString(body)) {
        fields.push({ component: `body.${k || 'field'}`, location: 'body', rawValue: v });
      }
      parsed = true;
    }
    if (!parsed) {
      fields.push({ component: 'body.raw', location: 'body', rawValue: body });
    }
  }

  return fields.slice(0, 140);
}

/**
 * Parses raw HTTP/1.1 request text pasted from curl, Burp, or DevTools
 * into a structured HttpRequestInput.
 */
export function parseRawHttpRequest(
  rawText: string,
  defaults?: { scheme?: HttpScheme; clientIp?: string }
): { ok: true; request: HttpRequestInput } | { ok: false; error: string } {
  const normalized = rawText.replace(/\r\n/g, '\n').trim();
  if (!normalized) {
    return { ok: false, error: 'Paste an HTTP request before analyzing.' };
  }

  const splitIdx = normalized.indexOf('\n\n');
  const headSection = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const body = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : '';

  const lines = headSection.split('\n').map((l) => l.trimEnd());
  if (lines.length === 0) {
    return { ok: false, error: 'Missing HTTP request line.' };
  }

  const requestLineMatch = lines[0].match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)(?:\s+HTTP\/[\d.]+)?$/i);
  if (!requestLineMatch) {
    return {
      ok: false,
      error: 'First line must look like: GET /search?q=test HTTP/1.1',
    };
  }

  const method = requestLineMatch[1].toUpperCase();
  const target = requestLineMatch[2];
  let scheme: HttpScheme = defaults?.scheme ?? 'https';
  let host = 'app.example.local';
  let path = '/';
  let query = '';

  if (/^https?:\/\//i.test(target)) {
    try {
      const url = new URL(target);
      scheme = url.protocol === 'http:' ? 'http' : 'https';
      host = url.host;
      path = url.pathname || '/';
      query = url.search.replace(/^\?/, '');
    } catch {
      return { ok: false, error: 'Request target URL is malformed.' };
    }
  } else {
    const qIdx = target.indexOf('?');
    path = qIdx >= 0 ? target.slice(0, qIdx) : target;
    query = qIdx >= 0 ? target.slice(qIdx + 1) : '';
  }

  const headers: Record<string, string> = {};
  const cookies: Record<string, string> = {};

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    const val = line.slice(colon + 1).trim();
    const lowerKey = key.toLowerCase();

    if (lowerKey === 'host') {
      host = val;
    } else if (lowerKey === 'cookie') {
      for (const pair of val.split(';')) {
        const eq = pair.indexOf('=');
        if (eq > 0) {
          cookies[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
        }
      }
      headers[key] = val;
    } else if (lowerKey === 'x-forwarded-proto' && (val === 'http' || val === 'https')) {
      scheme = val;
    } else {
      headers[key] = val;
    }
  }

  const contentType =
    Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ||
    (body.trim().startsWith('{') ? 'application/json' : body ? 'application/x-www-form-urlencoded' : '');

  return {
    ok: true,
    request: {
      scheme,
      method,
      host,
      path: path || '/',
      query,
      headers,
      cookies,
      body,
      contentType,
      clientIp: defaults?.clientIp || headers['X-Forwarded-For']?.split(',')[0]?.trim() || '203.0.113.42',
      tlsVersion: scheme === 'https' ? 'TLSv1.3' : undefined,
    },
  };
}

function truncateSnippet(text: string, max = SNIPPET_MAX_LENGTH): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max)}…`;
}

function describeComponent(component: string): string {
  if (component === 'path') return 'URL path';
  if (component.startsWith('query.')) return `query parameter "${component.slice(6)}"`;
  if (component.startsWith('header.')) return `HTTP header "${component.slice(7)}"`;
  if (component.startsWith('cookie.')) return `cookie "${component.slice(7)}"`;
  if (component === 'body.raw') return 'raw request body';
  if (component.startsWith('body.')) return `request body field "${component.slice(5)}"`;
  return component;
}

export function buildExplanation(params: {
  decision: WafDecision;
  mode: PolicyConfig['mode'];
  reasonCode: RequestEvaluation['reasonCode'];
  matches: RuleMatch[];
  totalScore: number;
  threshold: number;
  clientIp: string;
  rateLimit?: { count: number; limit: number; windowSec: number };
  matchedCidr?: string;
}): string {
  const { decision, mode, reasonCode, matches, totalScore, threshold, clientIp, rateLimit, matchedCidr } = params;

  if (reasonCode === 'ip_allowlist') {
    return `Allowed because client IP ${clientIp} matches allowlist entry ${matchedCidr ?? clientIp}. Rule inspection was bypassed for this trusted source.`;
  }
  if (reasonCode === 'ip_denylist') {
    return `Blocked because client IP ${clientIp} matches denylist entry ${matchedCidr ?? clientIp}. The request was rejected before reaching the inspection modules.`;
  }
  if (reasonCode === 'rate_limited' && rateLimit) {
    return `Blocked with HTTP 429 because client IP ${clientIp} exceeded the rate limit (${rateLimit.count} requests within ${rateLimit.windowSec}s, limit is ${rateLimit.limit}).`;
  }
  if (reasonCode === 'body_too_large') {
    return 'Blocked because the request body exceeded the configured maximum payload size limit.';
  }
  if (matches.length === 0) {
    return 'Allowed because no SQL injection, XSS, path traversal, or command injection rules matched any inspected URL, header, cookie, or body component.';
  }

  const primary = matches.find((m) => m.isGate) ?? [...matches].sort((a, b) => b.weight - a.weight || b.severity - a.severity)[0];
  const compLabel = describeComponent(primary.component);
  const decodeNote =
    primary.decodePasses > 0
      ? ` after ${primary.decodePasses} ${primary.decodePasses === 1 ? 'pass' : 'passes'} of decoding`
      : '';
  const extraCount = matches.length - 1;
  const extraNote =
    extraCount > 0 ? ` ${extraCount} additional rule ${extraCount === 1 ? 'match also contributed' : 'matches also contributed'} to the total score.` : '';

  if (reasonCode === 'gate_rule') {
    const verb = decision === 'block' ? 'Blocked' : 'Monitored (allowed in Monitor mode)';
    return `${verb} because high-confidence gate rule ${primary.ruleId} (${primary.name}) matched ${compLabel}${decodeNote}. Gate rules trigger immediately regardless of the anomaly threshold (${threshold}).${extraNote}`;
  }

  if (reasonCode === 'threshold_exceeded') {
    const verb = decision === 'block' ? 'Blocked' : 'Monitored (allowed in Monitor mode)';
    return `${verb} because cumulative anomaly score ${totalScore} reached the threshold of ${threshold}. Highest contributor was ${primary.ruleId} (${primary.name}) in ${compLabel}${decodeNote}.${extraNote}`;
  }

  return `Allowed because anomaly score ${totalScore} stayed below the blocking threshold of ${threshold} (mode: ${mode}). Minor signal noticed from ${primary.ruleId} (${primary.name}) in ${compLabel}${decodeNote}.`;
}

export interface EvaluateOptions {
  rateLimitResult?: {
    exceeded: boolean;
    count: number;
    limit: number;
    windowSec: number;
  };
  nowMs?: () => number;
}

export function evaluateRequest(
  req: HttpRequestInput,
  rules: WafRule[],
  policy: PolicyConfig,
  ipRules: IpRule[] = [],
  options: EvaluateOptions = {}
): RequestEvaluation {
  const clock = options.nowMs ?? (() => (typeof performance !== 'undefined' ? performance.now() : Date.now()));
  const start = clock();
  const pipelineSteps: PipelineStep[] = [];

  // 1. IP Allowlist / Denylist check (SecureProxy order)
  const allowMatch = ipRules.find((r) => r.action === 'allow' && matchesIpCidr(req.clientIp, r.cidr));
  const denyMatch = ipRules.find((r) => r.action === 'deny' && matchesIpCidr(req.clientIp, r.cidr));

  if (allowMatch) {
    const explanation = buildExplanation({
      decision: 'allow',
      mode: policy.mode,
      reasonCode: 'ip_allowlist',
      matches: [],
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      clientIp: req.clientIp,
      matchedCidr: allowMatch.cidr,
    });
    pipelineSteps.push(
      { step: 1, name: 'IP Access Control', status: 'pass', summary: `Matched allowlist (${allowMatch.cidr})`, detail: allowMatch.reason || 'Trusted IP entry' },
      { step: 2, name: 'Rate Limiting', status: 'skipped', summary: 'Bypassed', detail: 'Skipped due to allowlist match.' },
      { step: 3, name: 'Request Parsing', status: 'skipped', summary: 'Bypassed', detail: 'Skipped due to allowlist match.' },
      { step: 4, name: 'Canonicalization', status: 'skipped', summary: 'Bypassed', detail: 'Skipped due to allowlist match.' },
      { step: 5, name: 'Rule Detection', status: 'skipped', summary: 'Bypassed', detail: 'Skipped due to allowlist match.' },
      { step: 6, name: 'Decision Engine', status: 'pass', summary: 'ALLOW (200)', detail: explanation }
    );
    return {
      decision: 'allow',
      statusCode: 200,
      mode: policy.mode,
      reasonCode: 'ip_allowlist',
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      gateTriggered: false,
      matches: [],
      primaryRuleId: null,
      primaryCategory: null,
      primaryComponent: null,
      primarySnippet: null,
      explanation,
      pipelineSteps,
      normalizedFields: [],
      latencyMs: Number(Math.max(0.05, clock() - start).toFixed(2)),
    };
  }

  if (denyMatch) {
    const explanation = buildExplanation({
      decision: 'block',
      mode: policy.mode,
      reasonCode: 'ip_denylist',
      matches: [],
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      clientIp: req.clientIp,
      matchedCidr: denyMatch.cidr,
    });
    pipelineSteps.push(
      { step: 1, name: 'IP Access Control', status: 'block', summary: `Matched denylist (${denyMatch.cidr})`, detail: denyMatch.reason || 'Blocked IP entry' },
      { step: 2, name: 'Rate Limiting', status: 'skipped', summary: 'Stopped early', detail: 'Blocked at access control.' },
      { step: 3, name: 'Request Parsing', status: 'skipped', summary: 'Stopped early', detail: 'Blocked at access control.' },
      { step: 4, name: 'Canonicalization', status: 'skipped', summary: 'Stopped early', detail: 'Blocked at access control.' },
      { step: 5, name: 'Rule Detection', status: 'skipped', summary: 'Stopped early', detail: 'Blocked at access control.' },
      { step: 6, name: 'Decision Engine', status: 'block', summary: 'BLOCK (403)', detail: explanation }
    );
    return {
      decision: 'block',
      statusCode: 403,
      mode: policy.mode,
      reasonCode: 'ip_denylist',
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      gateTriggered: true,
      matches: [],
      primaryRuleId: null,
      primaryCategory: null,
      primaryComponent: 'clientIp',
      primarySnippet: req.clientIp,
      explanation,
      pipelineSteps,
      normalizedFields: [],
      latencyMs: Number(Math.max(0.05, clock() - start).toFixed(2)),
    };
  }

  pipelineSteps.push({
    step: 1,
    name: 'IP Access Control',
    status: 'pass',
    summary: `No rule matched ${req.clientIp}`,
    detail: `Checked ${ipRules.length} allow/deny entries.`,
  });

  // 2. Per-IP Rate Limit Check
  if (options.rateLimitResult?.exceeded) {
    const rl = options.rateLimitResult;
    const explanation = buildExplanation({
      decision: 'block',
      mode: policy.mode,
      reasonCode: 'rate_limited',
      matches: [],
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      clientIp: req.clientIp,
      rateLimit: rl,
    });
    pipelineSteps.push(
      { step: 2, name: 'Rate Limiting', status: 'block', summary: `Limit exceeded (${rl.count}/${rl.limit} per ${rl.windowSec}s)`, detail: `Client ${req.clientIp} throttled.` },
      { step: 3, name: 'Request Parsing', status: 'skipped', summary: 'Stopped early', detail: 'Rejected by rate limiter.' },
      { step: 4, name: 'Canonicalization', status: 'skipped', summary: 'Stopped early', detail: 'Rejected by rate limiter.' },
      { step: 5, name: 'Rule Detection', status: 'skipped', summary: 'Stopped early', detail: 'Rejected by rate limiter.' },
      { step: 6, name: 'Decision Engine', status: 'block', summary: 'BLOCK (429)', detail: explanation }
    );
    return {
      decision: 'block',
      statusCode: 429,
      mode: policy.mode,
      reasonCode: 'rate_limited',
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      gateTriggered: false,
      matches: [],
      primaryRuleId: 'RATE-LIMIT',
      primaryCategory: null,
      primaryComponent: 'clientIp',
      primarySnippet: req.clientIp,
      explanation,
      pipelineSteps,
      normalizedFields: [],
      latencyMs: Number(Math.max(0.05, clock() - start).toFixed(2)),
    };
  }

  pipelineSteps.push({
    step: 2,
    name: 'Rate Limiting',
    status: 'pass',
    summary: options.rateLimitResult
      ? `${options.rateLimitResult.count}/${options.rateLimitResult.limit} in ${options.rateLimitResult.windowSec}s`
      : `Within policy (${policy.rateLimitRequests}/${policy.rateLimitWindowSec}s)`,
    detail: 'Sliding-window check passed.',
  });

  // Body size safeguard
  if ((req.body || '').length > policy.maxBodyBytes) {
    const explanation = buildExplanation({
      decision: 'block',
      mode: policy.mode,
      reasonCode: 'body_too_large',
      matches: [],
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      clientIp: req.clientIp,
    });
    pipelineSteps.push(
      { step: 3, name: 'Request Parsing', status: 'block', summary: `Body exceeds ${policy.maxBodyBytes} bytes`, detail: `Received ${req.body.length} bytes.` },
      { step: 4, name: 'Canonicalization', status: 'skipped', summary: 'Stopped early', detail: 'Payload rejected before decoding.' },
      { step: 5, name: 'Rule Detection', status: 'skipped', summary: 'Stopped early', detail: 'Payload rejected before matching.' },
      { step: 6, name: 'Decision Engine', status: 'block', summary: 'BLOCK (413)', detail: explanation }
    );
    return {
      decision: 'block',
      statusCode: 413,
      mode: policy.mode,
      reasonCode: 'body_too_large',
      totalScore: 0,
      threshold: policy.anomalyThreshold,
      gateTriggered: false,
      matches: [],
      primaryRuleId: 'SIZE-LIMIT',
      primaryCategory: null,
      primaryComponent: 'body.raw',
      primarySnippet: `${req.body.length} bytes`,
      explanation,
      pipelineSteps,
      normalizedFields: [],
      latencyMs: Number(Math.max(0.05, clock() - start).toFixed(2)),
    };
  }

  // 3. Extract HTTP/HTTPS request components
  const fields = extractRequestFields(req);
  const locCounts = fields.reduce<Record<string, number>>((acc, f) => {
    acc[f.location] = (acc[f.location] ?? 0) + 1;
    return acc;
  }, {});
  const locSummary = Object.entries(locCounts)
    .map(([k, v]) => `${v} ${k}`)
    .join(', ');

  pipelineSteps.push({
    step: 3,
    name: 'Request Parsing',
    status: 'pass',
    summary: `Extracted ${fields.length} ${fields.length === 1 ? 'field' : 'fields'}`,
    detail: locSummary || 'No inspectable parameters found.',
  });

  // 4. Multi-pass Canonicalization
  const normalizedFields = fields.map((field) => {
    const norm = canonicalizeValue(field.rawValue, policy.maxDecodePasses);
    return {
      component: field.component,
      location: field.location,
      raw: truncateSnippet(norm.raw, 300),
      normalized: truncateSnippet(norm.normalized, 300),
      decodePasses: norm.decodePasses,
      transformations: norm.transformations,
      changed: norm.changed,
      _fullNormalized: norm.normalized,
      _fullRaw: norm.raw,
    };
  });

  const maxPassesUsed = normalizedFields.reduce((m, f) => Math.max(m, f.decodePasses), 0);
  const transformedCount = normalizedFields.filter((f) => f.transformations.length > 0 && !(f.transformations.length === 1 && f.transformations[0] === 'Lowercased')).length;

  pipelineSteps.push({
    step: 4,
    name: 'Canonicalization',
    status: maxPassesUsed >= 2 ? 'warn' : 'pass',
    summary:
      maxPassesUsed >= 2
        ? `Multi-pass decoding caught (${maxPassesUsed} passes)`
        : transformedCount > 0
          ? `${transformedCount} ${transformedCount === 1 ? 'field' : 'fields'} normalized`
          : 'No obfuscation detected',
    detail: `Up to ${policy.maxDecodePasses} URL decode passes, HTML entity decode, comment strip, whitespace collapse.`,
  });

  // 5. Rule-based Threat Detection
  const enabledRules = rules.filter((r) => r.enabled);
  const compiledRules: Array<{ rule: WafRule; regex: RegExp }> = [];
  for (const rule of enabledRules) {
    const check = validateRulePattern(rule.pattern, rule.flags);
    if (!check.valid) continue;
    compiledRules.push({
      rule,
      regex: new RegExp(rule.pattern, rule.flags.replace('g', '')),
    });
  }

  const matches: RuleMatch[] = [];
  const seenRuleComponent = new Set<string>();

  for (const field of normalizedFields) {
    for (const { rule, regex } of compiledRules) {
      const m = regex.exec(field._fullNormalized) || regex.exec(field._fullRaw);
      if (!m) continue;
      const dedupeKey = `${rule.ruleId}::${field.component}`;
      if (seenRuleComponent.has(dedupeKey)) continue;
      seenRuleComponent.add(dedupeKey);

      matches.push({
        ruleId: rule.ruleId,
        name: rule.name,
        category: rule.category,
        description: rule.description,
        severity: rule.severity,
        weight: rule.weight,
        isGate: rule.isGate,
        remediation: rule.remediation,
        component: field.component,
        location: field.location,
        rawSnippet: truncateSnippet(field._fullRaw),
        normalizedSnippet: truncateSnippet(field._fullNormalized),
        matchedText: truncateSnippet(m[0], 100),
        decodePasses: field.decodePasses,
        transformations: field.transformations,
      });
    }
  }

  // Deduplicate weight contribution per unique ruleId so repeating the same keyword across 3 headers doesn't artificially triple score
  const uniqueRuleWeights = new Map<string, number>();
  for (const match of matches) {
    if (!uniqueRuleWeights.has(match.ruleId)) {
      uniqueRuleWeights.set(match.ruleId, match.weight);
    }
  }
  const totalScore = Array.from(uniqueRuleWeights.values()).reduce((sum, w) => sum + w, 0);
  const gateTriggered = matches.some((m) => m.isGate);

  pipelineSteps.push({
    step: 5,
    name: 'Rule Detection',
    status: matches.length === 0 ? 'pass' : gateTriggered ? 'block' : 'warn',
    summary:
      matches.length === 0
        ? `0 of ${compiledRules.length} active rules matched`
        : `${uniqueRuleWeights.size} ${uniqueRuleWeights.size === 1 ? 'rule' : 'rules'} matched (score ${totalScore})`,
    detail:
      matches.length === 0
        ? 'Checked SQLi, XSS, Path Traversal, and Command Injection signatures.'
        : matches
            .slice(0, 4)
            .map((m) => `${m.ruleId} on ${m.component}`)
            .join(', '),
  });

  // 6. Decision Engine (Allow / Monitor / Block)
  let reasonCode: RequestEvaluation['reasonCode'] = 'clean';
  let decision: WafDecision = 'allow';
  let statusCode = 200;

  if (gateTriggered) {
    reasonCode = 'gate_rule';
    decision = policy.mode === 'prevention' ? 'block' : 'monitor';
    statusCode = decision === 'block' ? 403 : 200;
  } else if (totalScore >= policy.anomalyThreshold) {
    reasonCode = 'threshold_exceeded';
    decision = policy.mode === 'prevention' ? 'block' : 'monitor';
    statusCode = decision === 'block' ? 403 : 200;
  }

  const primary =
    matches.find((m) => m.isGate) ??
    [...matches].sort((a, b) => b.weight - a.weight || b.severity - a.severity)[0] ??
    null;

  const explanation = buildExplanation({
    decision,
    mode: policy.mode,
    reasonCode,
    matches,
    totalScore,
    threshold: policy.anomalyThreshold,
    clientIp: req.clientIp,
  });

  pipelineSteps.push({
    step: 6,
    name: 'Decision Engine',
    status: decision === 'block' ? 'block' : decision === 'monitor' ? 'warn' : 'pass',
    summary: `${decision.toUpperCase()} (${statusCode})`,
    detail: `Mode: ${policy.mode} · Score ${totalScore}/${policy.anomalyThreshold}${gateTriggered ? ' · Gate hit' : ''}`,
  });

  const cleanNormalizedFields = normalizedFields.map(
    ({ _fullNormalized: _n, _fullRaw: _r, ...rest }) => rest
  );

  return {
    decision,
    statusCode,
    mode: policy.mode,
    reasonCode,
    totalScore,
    threshold: policy.anomalyThreshold,
    gateTriggered,
    matches,
    primaryRuleId: primary?.ruleId ?? null,
    primaryCategory: primary?.category ?? null,
    primaryComponent: primary?.component ?? null,
    primarySnippet: primary?.rawSnippet ?? null,
    explanation,
    pipelineSteps,
    normalizedFields: cleanNormalizedFields,
    latencyMs: Number(Math.max(0.08, clock() - start).toFixed(2)),
  };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

/**
 * Evaluates a labeled benign + malicious HTTP/HTTPS corpus against the active rules
 * and computes Accuracy, Precision, Recall (Detection Rate), False Positive Rate, and Latency.
 */
export function runBenchmarkSuite(
  cases: BenchmarkCase[],
  rules: WafRule[],
  policy: PolicyConfig
): BenchmarkReport {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const latencies: number[] = [];

  const results: BenchmarkCaseResult[] = cases.map((c) => {
    const evalRes = evaluateRequest(c.request, rules, policy, []);
    // Treat either block (prevention mode) or monitor (monitor mode) as a positive detection
    const predictedMalicious = evalRes.decision === 'block' || evalRes.decision === 'monitor';
    let outcome: BenchmarkCaseResult['outcome'];
    if (c.expectedMalicious && predictedMalicious) {
      tp++;
      outcome = 'TP';
    } else if (!c.expectedMalicious && !predictedMalicious) {
      tn++;
      outcome = 'TN';
    } else if (!c.expectedMalicious && predictedMalicious) {
      fp++;
      outcome = 'FP';
    } else {
      fn++;
      outcome = 'FN';
    }
    latencies.push(evalRes.latencyMs);

    return {
      id: c.id,
      label: c.label,
      expectedMalicious: c.expectedMalicious,
      expectedCategory: c.expectedCategory,
      predictedMalicious,
      outcome,
      decision: evalRes.decision,
      statusCode: evalRes.statusCode,
      totalScore: evalRes.totalScore,
      primaryRuleId: evalRes.primaryRuleId,
      primaryComponent: evalRes.primaryComponent,
      explanation: evalRes.explanation,
      latencyMs: evalRes.latencyMs,
      note: c.note,
    };
  });

  const total = cases.length || 1;
  const sortedLat = [...latencies].sort((a, b) => a - b);
  const avgLat = latencies.reduce((s, x) => s + x, 0) / (latencies.length || 1);
  const accuracy = ((tp + tn) / total) * 100;
  const precision = tp + fp > 0 ? (tp / (tp + fp)) * 100 : 100;
  const recall = tp + fn > 0 ? (tp / (tp + fn)) * 100 : 100;
  const fpr = fp + tn > 0 ? (fp / (fp + tn)) * 100 : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  return {
    ranAt: new Date().toISOString(),
    mode: policy.mode,
    threshold: policy.anomalyThreshold,
    activeRulesCount: rules.filter((r) => r.enabled).length,
    totalCases: cases.length,
    tp,
    tn,
    fp,
    fn,
    accuracyPct: Number(accuracy.toFixed(1)),
    precisionPct: Number(precision.toFixed(1)),
    recallPct: Number(recall.toFixed(1)),
    fprPct: Number(fpr.toFixed(1)),
    f1Pct: Number(f1.toFixed(1)),
    avgLatencyMs: Number(avgLat.toFixed(2)),
    p50LatencyMs: percentile(sortedLat, 50),
    p95LatencyMs: percentile(sortedLat, 95),
    results,
  };
}
