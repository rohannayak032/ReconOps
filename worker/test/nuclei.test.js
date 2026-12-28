import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  EXCLUDED_TAGS,
  FIELD_CAPS,
  NUCLEI_TEMPLATES_DIR,
  buildNucleiArgs,
  hostnameUrl,
  httpTargets,
  parseNucleiJsonl,
  runNuclei,
} from '../src/nuclei.js';

// Real Nuclei v3.11.1 output (templates v10.5.4), captured from the local lab
// (lab.reconops.test, nginx in front of Juice Shop) with the args buildNucleiArgs makes.
const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

// Value of a flag in an args array, e.g. valueOf(args, '-rl') -> '50'.
const valueOf = (args, flag) => {
  const i = args.indexOf(flag);
  return i === -1 ? undefined : args[i + 1];
};

// ---- parseNucleiJsonl: the real lab output ----

test('parses every finding of the lab scan', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'));

  assert.equal(findings.length, 19);
  const bySeverity = Object.groupBy(findings, (f) => f.severity);
  assert.equal(bySeverity.medium.length, 1);
  assert.equal(bySeverity.info.length, 18);
});

test('maps a finding to the stored fields only', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'));

  assert.deepEqual(
    findings.find((f) => f.template_id === 'prometheus-metrics'),
    {
      template_id: 'prometheus-metrics',
      name: 'Prometheus Metrics - Detect',
      severity: 'medium',
      matched_at: 'http://172.19.0.3:80/metrics',
      matcher_name: '',
      description: 'Prometheus metrics page was detected.',
    },
  );
  for (const f of findings) {
    assert.deepEqual(Object.keys(f), ['template_id', 'name', 'severity', 'matched_at', 'matcher_name', 'description']);
    assert.ok(f.name, `${f.template_id} has a name`);
  }
});

test('keeps one row per matcher, e.g. each missing security header', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'));
  const headers = findings
    .filter((f) => f.template_id === 'http-missing-security-headers')
    .map((f) => f.matcher_name);

  assert.equal(headers.length, 7);
  assert.ok(headers.includes('content-security-policy'));
  assert.ok(headers.includes('strict-transport-security'));
});

test('falls back to the extractor name when a template has no matcher name', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'));
  const robots = findings.find((f) => f.template_id === 'robots-txt-endpoint');

  assert.equal(robots.matcher_name, 'endpoints');
});

test('trims descriptions and stores an empty one as null', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'));

  assert.equal(findings.find((f) => f.template_id === 'swagger-api').description, 'Public Swagger API was detected.');
  assert.equal(findings.find((f) => f.template_id === 'owasp-juice-shop-detect').description, null);
});

// ---- parseNucleiJsonl: hand-made lines ----

const line = (over = {}) => JSON.stringify({
  'template-id': 'tpl',
  info: { name: 'Thing', severity: 'high', description: 'desc' },
  'matched-at': 'http://1.2.3.4:80/x',
  ...over,
});

test('blank lines and Windows line endings are fine; no output means no findings', () => {
  assert.deepEqual(parseNucleiJsonl(''), []);
  assert.deepEqual(parseNucleiJsonl('\n\n'), []);
  assert.equal(parseNucleiJsonl(`${line()}\r\n\r\n${line({ 'matched-at': 'http://1.2.3.4:80/y' })}\r\n`).length, 2);
});

test('an unknown or missing severity becomes unknown; case is normalised', () => {
  const [a, b, c] = parseNucleiJsonl([
    line({ 'template-id': 'a', info: { name: 'A', severity: 'catastrophic' } }),
    line({ 'template-id': 'b', info: { name: 'B' } }),
    line({ 'template-id': 'c', info: { name: 'C', severity: 'CRITICAL' } }),
  ].join('\n'));

  assert.equal(a.severity, 'unknown');
  assert.equal(b.severity, 'unknown');
  assert.equal(c.severity, 'critical');
});

test('caps long fields, ending them with "..."', () => {
  const long = 'x'.repeat(10_000);
  const [f] = parseNucleiJsonl(line({
    'template-id': long,
    'matcher-name': long,
    'matched-at': `http://1.2.3.4/${long}`,
    info: { name: long, severity: 'low', description: long },
  }));

  for (const [field, max] of Object.entries(FIELD_CAPS)) {
    assert.equal(f[field].length, max, `${field} is capped at ${max}`);
    assert.ok(f[field].endsWith('...'));
  }
});

test('repeats of the same template, matcher and URL are merged, keeping the last', () => {
  const findings = parseNucleiJsonl([
    line({ info: { name: 'first', severity: 'low' } }),
    line({ info: { name: 'second', severity: 'low' } }),
  ].join('\n'));

  assert.deepEqual(findings.map((f) => f.name), ['second']);
});

test('a missing name falls back to the template id', () => {
  const [f] = parseNucleiJsonl(line({ info: { severity: 'info' } }));

  assert.equal(f.name, 'tpl');
});

test('a line that is not JSON throws, naming the line', () => {
  assert.throws(
    () => parseNucleiJsonl(`${line()}\n[INF] something\n`),
    /nuclei output line 2 is not JSON/,
  );
});

test('a JSON line that is not a finding throws', () => {
  assert.throws(() => parseNucleiJsonl('{"hello":"world"}'), /line 1 is not a finding/);
  assert.throws(() => parseNucleiJsonl(line({ 'matched-at': undefined, host: undefined })), /not a finding/);
});

// ---- httpTargets ----

const port = (p, service, extra = {}) => ({ port: p, protocol: 'tcp', state: 'open', service, tunnel: null, ...extra });

test('picks open http and https ports as URLs on the scanned IP', () => {
  const urls = httpTargets([
    port(22, 'ssh'),
    port(80, 'http'),
    port(443, 'https'),
    port(8080, 'http-proxy'),
    port(8443, 'http', { tunnel: 'ssl' }),
    port(9443, 'https-alt'),
    port(3000, 'ppp'),
    port(81, 'http', { state: 'closed' }),
    port(82, 'http', { state: 'filtered' }),
    port(83, null),
    port(80, 'http', { protocol: 'udp' }),
  ], '172.19.0.3');

  assert.deepEqual(urls, [
    'http://172.19.0.3:80',
    'https://172.19.0.3:443',
    'http://172.19.0.3:8080',
    'https://172.19.0.3:8443',
    'https://172.19.0.3:9443',
  ]);
});

test('puts an IPv6 address in brackets', () => {
  assert.deepEqual(httpTargets([port(80, 'http')], '2001:db8::1', 6), ['http://[2001:db8::1]:80']);
});

test('no HTTP ports gives an empty list', () => {
  assert.deepEqual(httpTargets([port(22, 'ssh')], '1.2.3.4'), []);
  assert.deepEqual(httpTargets([], '1.2.3.4'), []);
});

// ---- buildNucleiArgs ----

test('targets the checked IP and sends the hostname only as Host header and SNI', () => {
  const args = buildNucleiArgs({ urls: ['http://172.19.0.3:80'], hostHeader: 'lab.reconops.test' });

  // The only target is the IP URL: Nuclei never resolves the hostname itself.
  const targets = args.flatMap((a, i) => (a === '-u' ? [args[i + 1]] : []));
  assert.deepEqual(targets, ['http://172.19.0.3:80']);
  assert.equal(valueOf(args, '-H'), 'Host: lab.reconops.test');
  assert.equal(valueOf(args, '-sni'), 'lab.reconops.test');
  // The hostname appears nowhere else (not as a target, not in a list file).
  const mentions = args.filter((a) => a.includes('lab.reconops.test'));
  assert.deepEqual(mentions, ['Host: lab.reconops.test', 'lab.reconops.test']);
  assert.equal(args[args.indexOf('-sni') - 1], 'Host: lab.reconops.test');
});

test('an ip target gets no Host header or SNI', () => {
  const args = buildNucleiArgs({ urls: ['http://93.184.215.14:80'] });

  assert.ok(!args.includes('-H'));
  assert.ok(!args.includes('-sni'));
});

test('one -u per URL', () => {
  const args = buildNucleiArgs({ urls: ['http://1.2.3.4:80', 'https://1.2.3.4:443'] });

  assert.deepEqual(args.slice(0, 4), ['-u', 'http://1.2.3.4:80', '-u', 'https://1.2.3.4:443']);
});

test('uses the safe settings', () => {
  const args = buildNucleiArgs({ urls: ['http://1.2.3.4:80'] });

  assert.equal(valueOf(args, '-t'), NUCLEI_TEMPLATES_DIR);
  assert.equal(valueOf(args, '-pt'), 'http');
  assert.deepEqual(valueOf(args, '-etags').split(','), EXCLUDED_TAGS);
  assert.deepEqual(EXCLUDED_TAGS, ['dos', 'intrusive', 'fuzz']);
  assert.equal(valueOf(args, '-rl'), '50');
  assert.equal(valueOf(args, '-timeout'), '10');
  assert.equal(valueOf(args, '-retries'), '1');
  for (const flag of ['-ni', '-duc', '-dr', '-dut', '-no-stdin', '-jsonl', '-or', '-silent', '-nc']) {
    assert.ok(args.includes(flag), `has ${flag}`);
  }
});

test('never turns on risky features', () => {
  const args = buildNucleiArgs({ urls: ['http://1.2.3.4:80'], hostHeader: 'example.com' });

  for (const flag of ['-code', '-headless', '-dast', '-fuzz', '-lfa', '-ev', '-fr', '-fhr', '-up', '-ut', '-pd', '-dashboard', '-cup', '-l', '-list']) {
    assert.ok(!args.includes(flag), `must not have ${flag}`);
  }
});

test('refuses a Host header that is not a plain hostname (no header injection)', () => {
  for (const bad of ['lab.test\r\nX-Evil: 1', 'lab.test:8080', 'two words', '', '-oops', 'a'.repeat(300)]) {
    assert.throws(() => buildNucleiArgs({ urls: ['http://1.2.3.4:80'], hostHeader: bad }), /not a valid hostname/, bad);
  }
});

test('refuses to run with no URLs', () => {
  assert.throws(() => buildNucleiArgs({ urls: [] }), /at least one URL/);
});

// ---- runNuclei ----

function fakeExecFile(err, stdout = '', stderr = '') {
  const fn = (file, args, options, callback) => {
    fn.call = { file, args, options };
    setImmediate(() => callback(err, stdout, stderr));
    fn.child = { stdin: { ended: false, end() { this.ended = true; } } };
    return fn.child;
  };
  return fn;
}

test('runNuclei calls the nuclei binary directly with the args array and a hard timeout', async () => {
  const execFile = fakeExecFile(null, '{"x":1}\n');

  const out = await runNuclei(['-u', 'http://1.2.3.4:80'], { execFile, timeoutMs: 1234 });

  assert.equal(out, '{"x":1}\n');
  assert.equal(execFile.call.file, 'nuclei');
  assert.deepEqual(execFile.call.args, ['-u', 'http://1.2.3.4:80']);
  assert.equal(execFile.call.options.timeout, 1234);
  assert.equal(execFile.call.options.killSignal, 'SIGKILL');
  assert.ok(!execFile.call.options.shell, 'must never use a shell');
  assert.equal(execFile.child.stdin.ended, true, 'stdin is closed');
});

const runErrors = [
  ['a timeout', Object.assign(new Error('x'), { killed: true, signal: 'SIGKILL' }), '', 'nuclei timed out after 900s and was killed'],
  ['a non-zero exit', Object.assign(new Error('x'), { code: 1 }), '[FTL] Could not run nuclei: no templates\nmore', 'nuclei exited with code 1: [FTL] Could not run nuclei: no templates'],
  ['a missing binary', Object.assign(new Error('x'), { code: 'ENOENT' }), '', 'nuclei is not installed'],
  ['too much output', Object.assign(new Error('x'), { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }), '', 'nuclei output was too large'],
];

for (const [label, err, stderr, message] of runErrors) {
  test(`runNuclei turns ${label} into a short error`, async () => {
    await assert.rejects(runNuclei([], { execFile: fakeExecFile(err, '', stderr) }), { message });
  });
}

test('runNuclei really kills a process that runs past the timeout', async () => {
  // A real child process (node standing in for a hung nuclei), real timeout.
  const { execFile } = await import('node:child_process');
  const asNode = (_file, _args, options, callback) =>
    execFile(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], options, callback);
  const started = Date.now();

  await assert.rejects(runNuclei([], { execFile: asNode, timeoutMs: 300 }), /timed out/);
  assert.ok(Date.now() - started < 5000, 'should not wait for the child to finish');
});

// ---- hostnameUrl: matched_at on the scanned IP -> the target's hostname ----

const LAB_IP = '172.19.0.3';
const LAB = 'lab.reconops.test';

const rewrites = [
  ['http://172.19.0.3:80', 'http://lab.reconops.test:80'],
  ['http://172.19.0.3:80/metrics', 'http://lab.reconops.test:80/metrics'],
  ['https://172.19.0.3:8443/a/b?x=1&y=2#frag', 'https://lab.reconops.test:8443/a/b?x=1&y=2#frag'],
  ['http://172.19.0.3/no-port', 'http://lab.reconops.test/no-port'],
  ['HTTP://172.19.0.3:80/Case', 'HTTP://lab.reconops.test:80/Case'],
  ['http://172.19.0.3:80/path/with@at', 'http://lab.reconops.test:80/path/with@at'],
  ['http://172.19.0.3?q', 'http://lab.reconops.test?q'],
];
for (const [input, expected] of rewrites) {
  test(`hostnameUrl rewrites ${input}`, () => {
    assert.equal(hostnameUrl(input, LAB_IP, LAB), expected);
  });
}

const unchanged = [
  ['an unparseable value', 'not a url'],
  ['host:port without a scheme', '172.19.0.3:80'],
  ['a different IP', 'http://172.19.0.30:80/'],
  ['a different host', 'http://other.example.com/'],
  ['a non-http scheme', 'ftp://172.19.0.3/'],
  ['a javascript: URL', 'javascript:alert(1)'],
  ['a URL with user@', 'http://admin@172.19.0.3/'],
  ['a URL with user:password@', 'http://a:b@172.19.0.3/'],
  ['an empty string', ''],
];
for (const [label, input] of unchanged) {
  test(`hostnameUrl leaves ${label} as it is`, () => {
    assert.equal(hostnameUrl(input, LAB_IP, LAB), input);
  });
}

test('hostnameUrl matches an IPv6 address however it is spelled', () => {
  assert.equal(
    hostnameUrl('http://[2606:4700:0:0::1111]:80/x', '2606:4700::1111', 'v6.example.com'),
    'http://v6.example.com:80/x',
  );
});

test('hostnameUrl lower-cases the hostname and refuses one that is not a plain DNS name', () => {
  assert.equal(hostnameUrl('http://172.19.0.3/', LAB_IP, 'Lab.ReconOps.Test'), 'http://lab.reconops.test/');
  for (const bad of ['bad host', 'evil.test/x', 'a.test@b', 'x.test\r\nHost: y', '', null]) {
    assert.equal(hostnameUrl('http://172.19.0.3/', LAB_IP, bad), 'http://172.19.0.3/', String(bad));
  }
});

test('parseNucleiJsonl rewrites matched_at when given the address and hostname', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'), { address: LAB_IP, hostname: LAB });

  assert.equal(findings.length, 19);
  assert.ok(findings.every((f) => f.matched_at.startsWith('http://lab.reconops.test:80')));
});

test('parseNucleiJsonl leaves matched_at alone without a hostname (ip targets)', () => {
  const findings = parseNucleiJsonl(fixture('nuclei-lab.jsonl'), { address: LAB_IP, hostname: null });

  assert.ok(findings.every((f) => f.matched_at.startsWith('http://172.19.0.3:80')));
});

test('parseNucleiJsonl caps matched_at after the rewrite, so a longer hostname cannot overflow it', () => {
  const longPath = `/${'a'.repeat(FIELD_CAPS.matched_at)}`;
  const line = JSON.stringify({ 'template-id': 't', info: { severity: 'info' }, 'matched-at': `http://${LAB_IP}${longPath}` });
  const [finding] = parseNucleiJsonl(line, { address: LAB_IP, hostname: `${'b'.repeat(60)}.example.com` });

  assert.equal(finding.matched_at.length, FIELD_CAPS.matched_at);
  assert.ok(finding.matched_at.startsWith(`http://${'b'.repeat(60)}.example.com/aaa`));
});
