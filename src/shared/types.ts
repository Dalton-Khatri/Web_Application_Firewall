export type WafCategory = 'sqli' | 'xss' | 'path_traversal' | 'cmd_injection';
export type WafMode = 'prevention' | 'monitor';
export type WafDecision = 'allow' | 'monitor' | 'block';
export type HttpScheme = 'http' | 'https';
export type IpRuleAction = 'allow' | 'deny';

export interface WafRule {
  id: string;
  ruleId: string;
  name: string;
  category: WafCategory;
  description: string;
  pattern: string;
  flags: string;
  severity: number; // 1 (Low) to 6 (Critical)
  weight: number;   // Score added when matched
  isGate: boolean;  // High-confidence immediate block rule (inspired by PyWAF)
  enabled: boolean;
  remediation: string;
  isCustom?: boolean;
  updatedAt: string;
}

export interface PolicyConfig {
  mode: WafMode;
  anomalyThreshold: number;
  rateLimitRequests: number;
  rateLimitWindowSec: number;
  maxBodyBytes: number;
  maxDecodePasses: number;
  updatedAt: string;
}

export interface IpRule {
  id: string;
  cidr: string;
  action: IpRuleAction;
  reason: string;
  createdAt: string;
}

export interface KeyValuePair {
  key: string;
  value: string;
}

export interface HttpRequestInput {
  scheme: HttpScheme;
  method: string;
  host: string;
  path: string;
  query: string;
  headers: Record<string, string>;
  cookies: Record<string, string>;
  body: string;
  contentType?: string;
  clientIp: string;
  tlsVersion?: string;
  userAgent?: string;
}

export interface ExtractedField {
  component: string; // e.g., "path", "query.id", "body.comment", "header.user-agent"
  location: 'path' | 'query' | 'header' | 'cookie' | 'body';
  rawValue: string;
}

export interface NormalizationResult {
  raw: string;
  normalized: string;
  decodePasses: number;
  transformations: string[];
  changed: boolean;
}

export interface RuleMatch {
  ruleId: string;
  name: string;
  category: WafCategory;
  description: string;
  severity: number;
  weight: number;
  isGate: boolean;
  remediation: string;
  component: string;
  location: ExtractedField['location'];
  rawSnippet: string;
  normalizedSnippet: string;
  matchedText: string;
  decodePasses: number;
  transformations: string[];
}

export interface PipelineStep {
  step: number;
  name: string;
  status: 'pass' | 'warn' | 'block' | 'skipped';
  summary: string;
  detail: string;
}

export interface RequestEvaluation {
  decision: WafDecision;
  statusCode: number;
  mode: WafMode;
  reasonCode: 'clean' | 'threshold_exceeded' | 'gate_rule' | 'ip_allowlist' | 'ip_denylist' | 'rate_limited' | 'body_too_large';
  totalScore: number;
  threshold: number;
  gateTriggered: boolean;
  matches: RuleMatch[];
  primaryRuleId: string | null;
  primaryCategory: WafCategory | null;
  primaryComponent: string | null;
  primarySnippet: string | null;
  explanation: string;
  pipelineSteps: PipelineStep[];
  normalizedFields: Array<{
    component: string;
    location: ExtractedField['location'];
    raw: string;
    normalized: string;
    decodePasses: number;
    transformations: string[];
    changed: boolean;
  }>;
  latencyMs: number;
}

export interface RequestLog {
  id: string;
  timestamp: string;
  clientIp: string;
  scheme: HttpScheme;
  method: string;
  host: string;
  path: string;
  query: string;
  contentType: string;
  headers: Record<string, string>;
  cookies: Record<string, string>;
  bodyPreview: string;
  tlsVersion?: string;
  source: 'analyzer' | 'sandbox' | 'seed';
  statusCode: number;
  decision: WafDecision;
  mode: WafMode;
  reasonCode: RequestEvaluation['reasonCode'];
  totalScore: number;
  threshold: number;
  gateTriggered: boolean;
  primaryRuleId: string | null;
  primaryCategory: WafCategory | null;
  primaryComponent: string | null;
  primarySnippet: string | null;
  explanation: string;
  matches: RuleMatch[];
  pipelineSteps: PipelineStep[];
  normalizedFields: RequestEvaluation['normalizedFields'];
  latencyMs: number;
}

export interface DashboardStats {
  totalRequests: number;
  allowedCount: number;
  monitoredCount: number;
  blockedCount: number;
  blockRatePct: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  httpCount: number;
  httpsCount: number;
  activeRulesCount: number;
  totalRulesCount: number;
  categoryCounts: Array<{
    category: WafCategory;
    label: string;
    count: number;
    blocked: number;
    monitored: number;
  }>;
  topIps: Array<{
    ip: string;
    total: number;
    blocked: number;
    monitored: number;
    topReason: string;
  }>;
  topRules: Array<{
    ruleId: string;
    name: string;
    category: WafCategory;
    count: number;
    isGate: boolean;
  }>;
  timeline: Array<{
    label: string;
    allowed: number;
    monitored: number;
    blocked: number;
  }>;
}

export interface BenchmarkCase {
  id: string;
  label: string;
  expectedMalicious: boolean;
  expectedCategory: WafCategory | 'benign';
  note: string;
  request: HttpRequestInput;
}

export interface BenchmarkCaseResult {
  id: string;
  label: string;
  expectedMalicious: boolean;
  expectedCategory: WafCategory | 'benign';
  predictedMalicious: boolean;
  outcome: 'TP' | 'TN' | 'FP' | 'FN';
  decision: WafDecision;
  statusCode: number;
  totalScore: number;
  primaryRuleId: string | null;
  primaryComponent: string | null;
  explanation: string;
  latencyMs: number;
  note: string;
}

export interface BenchmarkReport {
  ranAt: string;
  mode: WafMode;
  threshold: number;
  activeRulesCount: number;
  totalCases: number;
  tp: number;
  tn: number;
  fp: number;
  fn: number;
  accuracyPct: number;
  precisionPct: number;
  recallPct: number;
  fprPct: number;
  f1Pct: number;
  avgLatencyMs: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  results: BenchmarkCaseResult[];
}
