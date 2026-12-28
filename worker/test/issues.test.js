import { test } from 'node:test';
import assert from 'node:assert/strict';
import { issueFingerprint, issueRows, normalizeMatchedAt } from '../src/issues.js';

const lab = { value: 'lab.reconops.test', type: 'domain' };
const ipTarget = { value: '93.184.215.14', type: 'ip' };

// ---- normalizeMatchedAt ----

const cases = [
  // [label, input, expected] for the lab (a domain target)
  ['drops the default http port', 'http://lab.reconops.test:80', 'http://lab.reconops.test'],
  ['drops the default https port', 'https://lab.reconops.test:443/x', 'https://lab.reconops.test/x'],
  ['keeps a non-default port', 'http://lab.reconops.test:8080/x', 'http://lab.reconops.test:8080/x'],
  ['keeps 443 on http (not its default)', 'http://lab.reconops.test:443/', 'http://lab.reconops.test:443'],
  ['trims a trailing slash', 'http://lab.reconops.test/metrics/', 'http://lab.reconops.test/metrics'],
  ['trims the root slash', 'http://lab.reconops.test/', 'http://lab.reconops.test'],
  ['lower-cases scheme and host, not the path', 'HTTP://LAB.ReconOps.TEST/Admin', 'http://lab.reconops.test/Admin'],
  ['keeps the query', 'http://lab.reconops.test/a/?b=1', 'http://lab.reconops.test/a?b=1'],
  ['turns the scanned IP into the hostname', 'http://172.19.0.3:80/metrics', 'http://lab.reconops.test/metrics'],
  ['...whatever the IP was that day', 'http://172.18.0.3:80/metrics', 'http://lab.reconops.test/metrics'],
  ['...including IPv6', 'http://[2606:4700::1111]:80/', 'http://lab.reconops.test'],
  ['drops user@', 'http://admin:pw@lab.reconops.test/x', 'http://lab.reconops.test/x'],
  ['handles host:port without a scheme', '172.19.0.3:80', 'lab.reconops.test:80'],
  ['trims whitespace', '  http://lab.reconops.test/x  ', 'http://lab.reconops.test/x'],
  ['leaves a non-http scheme alone', 'ftp://172.19.0.3/x', 'ftp://172.19.0.3/x'],
  ['leaves unparseable text alone', 'not a url', 'not a url'],
];
for (const [label, input, expected] of cases) {
  test(`normalizeMatchedAt ${label}`, () => {
    assert.equal(normalizeMatchedAt(input, lab), expected);
  });
}

test('normalizeMatchedAt keeps the IP of an ip target (there is no hostname to use)', () => {
  assert.equal(normalizeMatchedAt('http://93.184.215.14:80/x/', ipTarget), 'http://93.184.215.14/x');
  // A different IP stays itself too: only domain targets map IPs.
  assert.equal(normalizeMatchedAt('http://10.0.0.1/', ipTarget), 'http://10.0.0.1');
});

test('normalizeMatchedAt never maps a hostname to anything else', () => {
  assert.equal(normalizeMatchedAt('http://other.example.com/', lab), 'http://other.example.com');
});

// ---- issueFingerprint ----

const finding = (matched_at, extra = {}) => ({
  template_id: 'prometheus-metrics',
  matcher_name: '',
  matched_at,
  name: 'Prometheus Metrics - Detect',
  severity: 'medium',
  ...extra,
});

test('issueFingerprint is a sha256 hex string', () => {
  assert.match(issueFingerprint(finding('http://lab.reconops.test/metrics'), lab), /^[0-9a-f]{64}$/);
});

test('issueFingerprint is the same for the old IP form and the new hostname form', () => {
  const spellings = [
    'http://172.19.0.3:80/metrics', // stored before the hostname rewrite
    'http://172.18.0.3:80/metrics', // same, after the lab got another IP
    'http://lab.reconops.test:80/metrics', // stored now
    'http://LAB.reconops.test/metrics/',
  ];
  const prints = new Set(spellings.map((m) => issueFingerprint(finding(m), lab)));
  assert.equal(prints.size, 1);
});

test('issueFingerprint differs when the template, matcher or place differs', () => {
  const base = issueFingerprint(finding('http://lab.reconops.test/metrics'), lab);
  assert.notEqual(issueFingerprint(finding('http://lab.reconops.test/metrics', { template_id: 'other' }), lab), base);
  assert.notEqual(issueFingerprint(finding('http://lab.reconops.test/metrics', { matcher_name: 'x' }), lab), base);
  assert.notEqual(issueFingerprint(finding('http://lab.reconops.test/other'), lab), base);
  assert.notEqual(issueFingerprint(finding('https://lab.reconops.test/metrics'), lab), base);
});

test('issueFingerprint ignores name and severity (they can change between template versions)', () => {
  const a = issueFingerprint(finding('http://lab.reconops.test/m'), lab);
  const b = issueFingerprint(finding('http://lab.reconops.test/m', { name: 'Renamed', severity: 'high' }), lab);
  assert.equal(a, b);
});

test('issueFingerprint cannot be fooled by moving text between fields', () => {
  const a = issueFingerprint({ template_id: 'a', matcher_name: 'b', matched_at: 'c' }, lab);
  const b = issueFingerprint({ template_id: 'a\nb', matcher_name: '', matched_at: 'c' }, lab);
  assert.notEqual(a, b);
});

// ---- issueRows ----

test('issueRows merges findings that are the same issue and stores the normalized place', () => {
  const rows = issueRows(
    [finding('http://172.19.0.3:80/metrics'), finding('http://lab.reconops.test/metrics/'), finding('http://lab.reconops.test/x')],
    lab,
  );

  assert.equal(rows.length, 2);
  assert.deepEqual(rows.map((r) => r.matched_at), ['http://lab.reconops.test/metrics', 'http://lab.reconops.test/x']);
  assert.equal(rows[0].fingerprint, issueFingerprint(finding('http://lab.reconops.test/metrics'), lab));
});

test('issueRows caps a normalized place that got longer than the column allows', () => {
  const long = `http://172.19.0.3/${'a'.repeat(1990)}`;
  const [row] = issueRows([finding(long)], { value: `${'b'.repeat(60)}.example.com`, type: 'domain' });

  assert.equal(row.matched_at.length, 2000);
  assert.ok(row.matched_at.endsWith('...'));
});
