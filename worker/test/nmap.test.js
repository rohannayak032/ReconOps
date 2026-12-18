import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildNmapArgs, parseNmapXml, runNmap } from '../src/nmap.js';

// Real Nmap 7.992 output, captured from the local lab (see README "Local lab").
const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

// ---- parseNmapXml: real reports ----

test('parses the lab scan: nginx open on 80, the 99 closed ports are only a summary', () => {
  assert.deepEqual(parseNmapXml(fixture('nmap-lab.xml')), [
    { port: 80, protocol: 'tcp', state: 'open', service: 'http', product: 'nginx', version: null, tunnel: null },
  ]);
});

test('parses closed ports and an open port Nmap could not identify', () => {
  assert.deepEqual(parseNmapXml(fixture('nmap-juice-shop.xml')), [
    { port: 22, protocol: 'tcp', state: 'closed', service: 'ssh', product: null, version: null, tunnel: null },
    { port: 80, protocol: 'tcp', state: 'closed', service: 'http', product: null, version: null, tunnel: null },
    { port: 3000, protocol: 'tcp', state: 'open', service: 'ppp', product: null, version: null, tunnel: null },
  ]);
});

// ---- parseNmapXml: small hand-made reports ----

const report = (body, exit = 'success', extra = '') => `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.992">
${body}
<runstats><finished exit="${exit}" ${extra}/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>`;

test('a host with no listed ports gives an empty list', () => {
  const xml = report('<host><status state="up"/><ports><extraports state="closed" count="100"/></ports></host>');

  assert.deepEqual(parseNmapXml(xml), []);
});

test('a host that is down (no <host> at all) gives an empty list', () => {
  assert.deepEqual(parseNmapXml(report('')), []);
});

test('keeps product and version, and handles filtered ports without a service', () => {
  const xml = report(`<host><ports>
    <port protocol="tcp" portid="22"><state state="open"/>
      <service name="ssh" product="OpenSSH" version="9.9p1"/></port>
    <port protocol="tcp" portid="25"><state state="filtered"/></port>
  </ports></host>`);

  assert.deepEqual(parseNmapXml(xml), [
    { port: 22, protocol: 'tcp', state: 'open', service: 'ssh', product: 'OpenSSH', version: '9.9p1', tunnel: null },
    { port: 25, protocol: 'tcp', state: 'filtered', service: null, product: null, version: null, tunnel: null },
  ]);
});

test('decodes XML entities in attribute values', () => {
  const xml = report(`<host><ports><port protocol="tcp" portid="80"><state state="open"/>
    <service name="http" product="Caddy &amp; friends"/></port></ports></host>`);

  assert.equal(parseNmapXml(xml)[0].product, 'Caddy & friends');
});

test('throws on a report Nmap marked as an error, with the first line of its message', () => {
  const xml = report('', 'error', 'errormsg="NSE: failed to initialize the script engine:&#xa;could not locate nse_main.lua"');

  assert.throws(() => parseNmapXml(xml), {
    message: 'nmap reported an error: NSE: failed to initialize the script engine:',
  });
});

const badReports = [
  ['empty output', '', /not an nmap XML report/],
  ['plain text', 'Starting Nmap 7.992', /not an nmap XML report/],
  ['a different XML document', '<html><body/></html>', /not an nmap XML report/],
  ['a report cut off before runstats', '<nmaprun><host></host></nmaprun>', /incomplete/],
  ['a port number out of range', report('<host><ports><port protocol="tcp" portid="70000"><state state="open"/></port></ports></host>'), /unexpected port/],
  ['a non-numeric port', report('<host><ports><port protocol="tcp" portid="http"><state state="open"/></port></ports></host>'), /unexpected port/],
  ['an unknown protocol', report('<host><ports><port protocol="icmp" portid="1"><state state="open"/></port></ports></host>'), /unexpected port/],
  ['a port without a state', report('<host><ports><port protocol="tcp" portid="80"/></ports></host>'), /unexpected port/],
];

for (const [label, xml, error] of badReports) {
  test(`throws on ${label}`, () => {
    assert.throws(() => parseNmapXml(xml), error);
  });
}

// ---- buildNmapArgs ----

test('builds the args for an IPv4 address, with the address last', () => {
  assert.deepEqual(buildNmapArgs('93.184.215.14', 4), [
    '-sT', '-sV', '--unprivileged', '-F', '-Pn', '-n', '-T4',
    '--max-retries', '2', '--host-timeout', '5m', '--noninteractive',
    '-oX', '-', '93.184.215.14',
  ]);
});

test('adds -6 for an IPv6 address', () => {
  const args = buildNmapArgs('2606:4700:4700::1111', 6);

  assert.ok(args.includes('-6'));
  assert.equal(args.at(-1), '2606:4700:4700::1111');
});

test('never asks for root-only or intrusive features', () => {
  const args = buildNmapArgs('93.184.215.14', 4);

  for (const flag of ['-sS', '-sU', '-O', '-A', '-sC', '--script', '--privileged']) {
    assert.ok(!args.includes(flag), `${flag} must not be used`);
  }
  assert.ok(args.includes('-n'), 'Nmap must not do its own DNS lookups');
  assert.ok(args.every((a) => typeof a === 'string'), 'every argument is a plain string');
});

// ---- runNmap ----

// Fake execFile: records the call and answers with (err, stdout, stderr).
function fakeExecFile(err, stdout = '', stderr = '') {
  const fn = (file, args, options, callback) => {
    fn.call = { file, args, options };
    setImmediate(() => callback(err, stdout, stderr));
  };
  return fn;
}

test('runNmap calls the nmap binary directly with the args array and a hard timeout', async () => {
  const execFile = fakeExecFile(null, '<nmaprun/>');

  const out = await runNmap(['-sT', '1.1.1.1'], { execFile, timeoutMs: 1234 });

  assert.equal(out, '<nmaprun/>');
  assert.equal(execFile.call.file, 'nmap');
  assert.deepEqual(execFile.call.args, ['-sT', '1.1.1.1']);
  assert.equal(execFile.call.options.timeout, 1234);
  assert.equal(execFile.call.options.killSignal, 'SIGKILL');
  assert.ok(!execFile.call.options.shell, 'must never use a shell');
});

const runErrors = [
  ['a timeout', Object.assign(new Error('x'), { killed: true, signal: 'SIGKILL' }), '', 'nmap timed out after 360s and was killed'],
  ['a non-zero exit', Object.assign(new Error('x'), { code: 1 }), 'NSE: failed\n  stack traceback:\n  [C]: in ?', 'nmap exited with code 1: NSE: failed'],
  ['a non-zero exit with no stderr', Object.assign(new Error('x'), { code: 2 }), '', 'nmap exited with code 2'],
  ['a missing binary', Object.assign(new Error('x'), { code: 'ENOENT' }), '', 'nmap is not installed'],
  ['too much output', Object.assign(new Error('x'), { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }), '', 'nmap output was too large'],
];

for (const [label, err, stderr, message] of runErrors) {
  test(`runNmap turns ${label} into a short error`, async () => {
    await assert.rejects(runNmap([], { execFile: fakeExecFile(err, '', stderr) }), { message });
  });
}

test('runNmap really kills a process that runs past the timeout', async () => {
  // A real child process (node itself standing in for a hung nmap), real timeout.
  const { execFile } = await import('node:child_process');
  const asNode = (_file, _args, options, callback) =>
    execFile(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], options, callback);
  const started = Date.now();

  await assert.rejects(runNmap([], { execFile: asNode, timeoutMs: 300 }), /timed out/);
  assert.ok(Date.now() - started < 5000, 'should not wait for the child to finish');
});

test('keeps the ssl tunnel, so https on any port can be told apart from http', () => {
  const xml = report(`<host><ports><port protocol="tcp" portid="8443"><state state="open"/>
    <service name="http" tunnel="ssl" product="nginx"/></port></ports></host>`);

  assert.equal(parseNmapXml(xml)[0].tunnel, 'ssl');
});
