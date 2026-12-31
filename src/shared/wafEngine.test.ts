import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalizeValue,
  evaluateRequest,
  matchesIpCidr,
  parseRawHttpRequest,
  runBenchmarkSuite,
  validateRulePattern,
} from './wafEngine';
import { BENCHMARK_CORPUS, DEFAULT_POLICY, INITIAL_IP_RULES, INITIAL_RULES } from './seedData';

test('canonicalizeValue catches double URL encoding and SQL inline comments', () => {
  const doubleEncoded = canonicalizeValue('%2527%2520UNION%2520SELECT%25201--');
  assert.equal(doubleEncoded.decodePasses, 2);
  assert.ok(doubleEncoded.normalized.includes("' union select 1--"));

  const commentSplit = canonicalizeValue('UNI/**/ON SEL/*x*/ECT password');
  assert.ok(commentSplit.normalized.includes('union select password'));
  assert.ok(commentSplit.transformations.includes('Inline SQL comments stripped'));
});

test('evaluateRequest blocks SQLi gate rule in prevention mode and monitors in monitor mode', () => {
  const attack = {
    scheme: 'https' as const,
    method: 'GET',
    host: 'shop.local',
    path: '/items',
    query: 'id=1 UNION SELECT username, password FROM users--',
    headers: { 'User-Agent': 'Mozilla/5.0' },
    cookies: {},
    body: '',
    clientIp: '203.0.113.42',
  };

  const blocked = evaluateRequest(attack, INITIAL_RULES, { ...DEFAULT_POLICY, mode: 'prevention' });
  assert.equal(blocked.decision, 'block');
  assert.equal(blocked.statusCode, 403);
  assert.equal(blocked.primaryRuleId, 'SQLI-001');
  assert.equal(blocked.primaryComponent, 'query.id');
  assert.ok(blocked.explanation.includes('Blocked because high-confidence gate rule SQLI-001'));

  const monitored = evaluateRequest(attack, INITIAL_RULES, { ...DEFAULT_POLICY, mode: 'monitor' });
  assert.equal(monitored.decision, 'monitor');
  assert.equal(monitored.statusCode, 200);
  assert.ok(monitored.explanation.includes('Monitored'));
});

test('evaluateRequest allows benign apostrophe queries and normal JSON', () => {
  const benign = {
    scheme: 'https' as const,
    method: 'GET',
    host: 'shop.local',
    path: '/search',
    query: "q=select a jacket for O'Brien",
    headers: { 'User-Agent': 'Mozilla/5.0' },
    cookies: {},
    body: '',
    clientIp: '192.0.2.10',
  };
  const result = evaluateRequest(benign, INITIAL_RULES, DEFAULT_POLICY);
  assert.equal(result.decision, 'allow');
  assert.equal(result.statusCode, 200);
  assert.equal(result.matches.length, 0);
});

test('evaluateRequest detects XSS in JSON body and Path Traversal in double-encoded query', () => {
  const xssRes = evaluateRequest(
    {
      scheme: 'https',
      method: 'POST',
      host: 'forum.local',
      path: '/api/comment',
      query: '',
      headers: { 'Content-Type': 'application/json' },
      cookies: {},
      body: JSON.stringify({ text: '<img src=x onerror="alert(1)">' }),
      contentType: 'application/json',
      clientIp: '192.0.2.11',
    },
    INITIAL_RULES,
    DEFAULT_POLICY
  );
  assert.equal(xssRes.decision, 'block');
  assert.equal(xssRes.primaryCategory, 'xss');
  assert.equal(xssRes.primaryComponent, 'body.text');

  const ptRes = evaluateRequest(
    {
      scheme: 'http',
      method: 'GET',
      host: 'files.local',
      path: '/download',
      query: 'file=%252e%252e%252f%252e%252e%252fetc%252fpasswd',
      headers: {},
      cookies: {},
      body: '',
      clientIp: '192.0.2.12',
    },
    INITIAL_RULES,
    DEFAULT_POLICY
  );
  assert.equal(ptRes.decision, 'block');
  assert.equal(ptRes.primaryCategory, 'path_traversal');
});

test('IP allowlist and denylist CIDR matching behave accurately', () => {
  assert.equal(matchesIpCidr('10.10.5.9', '10.10.0.0/16'), true);
  assert.equal(matchesIpCidr('10.11.5.9', '10.10.0.0/16'), false);

  const denied = evaluateRequest(
    {
      scheme: 'https',
      method: 'GET',
      host: 'site.local',
      path: '/',
      query: '',
      headers: {},
      cookies: {},
      body: '',
      clientIp: '198.51.100.77',
    },
    INITIAL_RULES,
    DEFAULT_POLICY,
    INITIAL_IP_RULES
  );
  assert.equal(denied.decision, 'block');
  assert.equal(denied.reasonCode, 'ip_denylist');
});

test('parseRawHttpRequest parses full HTTP/1.1 request including cookies and JSON body', () => {
  const raw = [
    'POST /api/login?next=/home HTTP/1.1',
    'Host: auth.example.local',
    'Content-Type: application/json',
    'Cookie: sid=abc123; lang=en',
    'User-Agent: TestClient/1.0',
    '',
    '{"user":"admin","pass":"test"}',
  ].join('\r\n');

  const parsed = parseRawHttpRequest(raw, { scheme: 'https' });
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.request.method, 'POST');
    assert.equal(parsed.request.host, 'auth.example.local');
    assert.equal(parsed.request.path, '/api/login');
    assert.equal(parsed.request.query, 'next=/home');
    assert.equal(parsed.request.cookies.sid, 'abc123');
    assert.ok(parsed.request.body.includes('"user":"admin"'));
  }
});

test('validateRulePattern rejects broken regexes and nested quantifiers', () => {
  assert.equal(validateRulePattern('[unclosed').valid, false);
  assert.equal(validateRulePattern('(a+)+').valid, false);
  assert.equal(validateRulePattern('\\bunion\\b\\s+select', 'i').valid, true);
});

test('runBenchmarkSuite achieves high detection rate and low false positive rate on seed corpus', () => {
  const report = runBenchmarkSuite(BENCHMARK_CORPUS, INITIAL_RULES, DEFAULT_POLICY);
  assert.equal(report.totalCases, BENCHMARK_CORPUS.length);
  assert.ok(report.recallPct >= 95, `Expected recall >= 95%, got ${report.recallPct}%`);
  assert.equal(report.fprPct, 0, `Expected 0% FPR on seed benign corpus, got ${report.fprPct}%`);
});
