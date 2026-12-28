import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { UnrecoverableError } from 'bullmq';
import {
  SAVE_FINDINGS,
  SAVE_PORTS,
  createNmapWork,
  findingColumns,
  portColumns,
  resolveScanAddress,
} from '../src/nmap-work.js';
import { PartialScanError } from '../src/process-scan.js';
import { createTargetPolicy } from '../src/target-policy.js';

const strict = createTargetPolicy('');
const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

// Fake dns.lookup(name, { all: true }).
const fakeLookup = (addresses) => {
  const fn = async (name, options) => {
    fn.calls.push({ name, options });
    if (addresses instanceof Error) throw addresses;
    return addresses;
  };
  fn.calls = [];
  return fn;
};
const neverLookup = async () => {
  throw new Error('should not look anything up');
};

const domain = (value) => ({ value, type: 'domain' });
const ip = (value) => ({ value, type: 'ip' });

// ---- the policy copy ----

test('worker/src/target-policy.js is identical to the api copy', (t) => {
  const apiCopy = new URL('../../api/src/target-policy.js', import.meta.url);
  if (!existsSync(apiCopy)) return t.skip('api/ not available here');
  const read = (url) => readFileSync(url, 'utf8').replace(/\r\n/g, '\n');

  assert.equal(
    read(new URL('../src/target-policy.js', import.meta.url)),
    read(apiCopy),
    'copy api/src/target-policy.js to worker/src/ after changing it',
  );
});

// ---- resolveScanAddress ----

test('an ip target is checked directly, without DNS', async () => {
  const result = await resolveScanAddress(ip('93.184.215.14'), { policy: strict, lookup: neverLookup });

  assert.deepEqual(result, { address: '93.184.215.14', family: 4 });
});

test('an ipv6 target keeps family 6', async () => {
  const result = await resolveScanAddress(ip('2606:4700:4700::1111'), { policy: strict, lookup: neverLookup });

  assert.deepEqual(result, { address: '2606:4700:4700::1111', family: 6 });
});

test('a private ip target is refused for good (no retries)', async () => {
  await assert.rejects(
    resolveScanAddress(ip('10.0.0.5'), { policy: strict, lookup: neverLookup }),
    (err) => err instanceof UnrecoverableError && /private or reserved/.test(err.message),
  );
});

test('a domain resolves to its checked IPv4 address, asking for every address', async () => {
  const lookup = fakeLookup([
    { address: '2606:4700:4700::1111', family: 6 },
    { address: '93.184.215.14', family: 4 },
  ]);

  const result = await resolveScanAddress(domain('example.com'), { policy: strict, lookup });

  assert.deepEqual(result, { address: '93.184.215.14', family: 4 });
  assert.deepEqual(lookup.calls, [{ name: 'example.com', options: { all: true } }]);
});

test('an IPv6-only domain uses its IPv6 address', async () => {
  const lookup = fakeLookup([{ address: '2606:4700:4700::1111', family: 6 }]);

  const result = await resolveScanAddress(domain('example.com'), { policy: strict, lookup });

  assert.equal(result.family, 6);
});

test('a domain with any private address is refused, even if another is public', async () => {
  const lookup = fakeLookup([
    { address: '93.184.215.14', family: 4 },
    { address: '169.254.169.254', family: 4 },
  ]);

  await assert.rejects(resolveScanAddress(domain('example.com'), { policy: strict, lookup }), UnrecoverableError);
});

test('an allow-listed hostname may resolve to a private address', async () => {
  const lookup = fakeLookup([{ address: '172.19.0.3', family: 4 }]);
  const policy = createTargetPolicy('lab.reconops.test');

  const result = await resolveScanAddress(domain('lab.reconops.test'), { policy, lookup });

  assert.equal(result.address, '172.19.0.3');
});

test('an allow-listed IP is allowed behind a domain', async () => {
  const lookup = fakeLookup([{ address: '192.168.56.10', family: 4 }]);
  const policy = createTargetPolicy('192.168.56.10');

  const result = await resolveScanAddress(domain('box.example.com'), { policy, lookup });

  assert.equal(result.address, '192.168.56.10');
});

test('a DNS failure is a normal (retryable) error', async () => {
  const lookup = fakeLookup(Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' }));

  await assert.rejects(
    resolveScanAddress(domain('gone.example.com'), { policy: strict, lookup }),
    (err) => !(err instanceof UnrecoverableError) && err.code === 'ENOTFOUND',
  );
});

test('a cidr target is refused', async () => {
  await assert.rejects(
    resolveScanAddress({ value: '10.0.0.0/24', type: 'cidr' }, { policy: strict, lookup: neverLookup }),
    UnrecoverableError,
  );
});

// ---- portColumns ----

test('portColumns turns rows into one array per column, nulls for missing fields', () => {
  const columns = portColumns([
    { port: 22, protocol: 'tcp', state: 'open', service: 'ssh', product: 'OpenSSH', version: '9.9' },
    { port: 25, protocol: 'tcp', state: 'filtered', service: null, product: null, version: null },
  ]);

  assert.deepEqual(columns, [
    [22, 25],
    ['tcp', 'tcp'],
    ['open', 'filtered'],
    ['ssh', null],
    ['OpenSSH', null],
    ['9.9', null],
  ]);
});

test('portColumns drops duplicate protocol/port pairs (keeps the last)', () => {
  const [ports, , states] = portColumns([
    { port: 80, protocol: 'tcp', state: 'filtered' },
    { port: 80, protocol: 'tcp', state: 'open' },
    { port: 80, protocol: 'udp', state: 'open' },
  ]);

  assert.deepEqual(ports, [80, 80]);
  assert.deepEqual(states, ['open', 'open']);
});

// ---- createNmapWork ----

const SCAN = { id: 'scan-1', target_id: 'target-1' };

function fakeDb(target = { value: 'lab.reconops.test', type: 'domain' }) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.startsWith('SELECT value, type FROM targets')) return { rows: target ? [target] : [] };
      if (sql === SAVE_PORTS || sql === SAVE_FINDINGS) return { rows: [] };
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

const neverNuclei = async () => assert.fail('nuclei must not run');
const savesOf = (db, sql) => db.calls.filter((c) => c.sql === sql);

// Fake runNuclei: records the args, returns the given JSONL (or throws an Error).
const fakeNuclei = (output = '') => {
  const fn = async (args) => {
    fn.calls.push(args);
    if (output instanceof Error) throw output;
    return output;
  };
  fn.calls = [];
  return fn;
};

// The lab work: lab.reconops.test at 172.19.0.3, nginx on port 80.
const labWork = (db, runNucleiScan) => createNmapWork({
  db,
  policy: createTargetPolicy('lab.reconops.test'),
  lookup: fakeLookup([{ address: '172.19.0.3', family: 4 }]),
  run: async () => fixture('nmap-lab.xml'),
  runNucleiScan,
  log: () => {},
});

test('work: scans the checked IP and saves the parsed ports', async () => {
  const db = fakeDb();
  const runs = [];
  const work = createNmapWork({
    db,
    policy: createTargetPolicy('lab.reconops.test'),
    lookup: fakeLookup([{ address: '172.19.0.3', family: 4 }]),
    run: async (args) => {
      runs.push(args);
      return fixture('nmap-lab.xml');
    },
    runNucleiScan: fakeNuclei(''),
    log: () => {},
  });

  await work(SCAN);

  assert.equal(runs.length, 1);
  assert.equal(runs[0].at(-1), '172.19.0.3', 'nmap gets the checked IP, not the hostname');
  assert.deepEqual(db.calls[0].params, ['target-1']);
  const save = db.calls.find((c) => c.sql === SAVE_PORTS);
  assert.deepEqual(save.params, ['scan-1', [80], ['tcp'], ['open'], ['http'], ['nginx'], [null]]);
});

test('work: a refused target never runs nmap or saves anything', async () => {
  const db = fakeDb();
  const work = createNmapWork({
    db,
    policy: strict, // lab.reconops.test not allowed
    lookup: fakeLookup([{ address: '172.19.0.3', family: 4 }]),
    run: async () => assert.fail('nmap must not run'),
    runNucleiScan: neverNuclei,
    log: () => {},
  });

  await assert.rejects(work(SCAN), UnrecoverableError);
  assert.ok(!db.calls.some((c) => c.sql === SAVE_PORTS));
});

test('work: a deleted target fails for good', async () => {
  const work = createNmapWork({ db: fakeDb(null), policy: strict, log: () => {} });

  await assert.rejects(work(SCAN), /target not found/);
});

test('work: an nmap failure is passed on and nothing is saved', async () => {
  const db = fakeDb(ip('93.184.215.14'));
  const work = createNmapWork({
    db,
    policy: strict,
    run: async () => {
      throw new Error('nmap timed out after 360s and was killed');
    },
    runNucleiScan: neverNuclei,
    log: () => {},
  });

  // Not a PartialScanError: nothing was saved, so the final attempt is 'failed'.
  await assert.rejects(work(SCAN), (err) => /timed out/.test(err.message) && !(err instanceof PartialScanError));
  assert.ok(!db.calls.some((c) => c.sql === SAVE_PORTS || c.sql === SAVE_FINDINGS));
});

test('work: no open ports still saves (an empty list clears old rows)', async () => {
  const db = fakeDb(ip('93.184.215.14'));
  const empty = '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>';
  const work = createNmapWork({ db, policy: strict, run: async () => empty, runNucleiScan: neverNuclei, log: () => {} });

  await work(SCAN);

  const save = db.calls.find((c) => c.sql === SAVE_PORTS);
  assert.deepEqual(save.params, ['scan-1', [], [], [], [], [], []]);
});

// ---- the Nuclei step ----

test('work: runs nuclei on the open HTTP port of the checked IP, with the hostname as Host', async () => {
  const db = fakeDb();
  const nuclei = fakeNuclei(fixture('nuclei-lab.jsonl'));

  await labWork(db, nuclei)(SCAN);

  assert.equal(nuclei.calls.length, 1);
  const args = nuclei.calls[0];
  const targets = args.flatMap((a, i) => (a === '-u' ? [args[i + 1]] : []));
  assert.deepEqual(targets, ['http://172.19.0.3:80'], 'nuclei connects to the checked IP only');
  assert.equal(args[args.indexOf('-H') + 1], 'Host: lab.reconops.test');
  assert.equal(args[args.indexOf('-sni') + 1], 'lab.reconops.test');
});

test('work: saves ports first, then the parsed findings', async () => {
  const db = fakeDb();

  await labWork(db, fakeNuclei(fixture('nuclei-lab.jsonl')))(SCAN);

  const order = db.calls.map((c) => c.sql).filter((sql) => sql === SAVE_PORTS || sql === SAVE_FINDINGS);
  assert.deepEqual(order, [SAVE_PORTS, SAVE_FINDINGS]);
  const [save] = savesOf(db, SAVE_FINDINGS);
  assert.equal(save.params[0], 'scan-1');
  assert.equal(save.params[1].length, 19, 'one row per finding');
  assert.ok(save.params[3].includes('medium'));
});

test('work: saved findings point at the hostname, not the internal IP', async () => {
  const db = fakeDb();

  await labWork(db, fakeNuclei(fixture('nuclei-lab.jsonl')))(SCAN);

  const matchedAt = savesOf(db, SAVE_FINDINGS)[0].params[4];
  assert.equal(matchedAt.length, 19);
  assert.ok(matchedAt.every((m) => m.startsWith('http://lab.reconops.test:80')), matchedAt.join(' '));
  assert.ok(matchedAt.includes('http://lab.reconops.test:80/metrics'), 'path and port are kept');
});

test('work: an ip target keeps matched_at as Nuclei wrote it', async () => {
  const db = fakeDb(ip('93.184.215.14'));
  const line = JSON.stringify({ 'template-id': 't', info: { name: 'n', severity: 'info' }, 'matched-at': 'http://93.184.215.14:80/x' });
  const work = createNmapWork({ db, policy: strict, run: async () => fixture('nmap-lab.xml'), runNucleiScan: fakeNuclei(line), log: () => {} });

  await work(SCAN);

  assert.deepEqual(savesOf(db, SAVE_FINDINGS)[0].params[4], ['http://93.184.215.14:80/x']);
});

test('work: an ip target runs nuclei without a Host header', async () => {
  const db = fakeDb(ip('93.184.215.14'));
  const nuclei = fakeNuclei('');
  const work = createNmapWork({ db, policy: strict, run: async () => fixture('nmap-lab.xml'), runNucleiScan: nuclei, log: () => {} });

  await work(SCAN);

  assert.ok(!nuclei.calls[0].includes('-H'));
  assert.ok(nuclei.calls[0].includes('http://93.184.215.14:80'));
});

test('work: no open HTTP ports skips nuclei and clears old findings', async () => {
  const db = fakeDb();
  const work = createNmapWork({
    db,
    policy: createTargetPolicy('lab.reconops.test'),
    lookup: fakeLookup([{ address: '172.19.0.3', family: 4 }]),
    run: async () => fixture('nmap-juice-shop.xml'), // only 3000/ppp open
    runNucleiScan: neverNuclei,
    log: () => {},
  });

  await work(SCAN);

  const [save] = savesOf(db, SAVE_FINDINGS);
  assert.deepEqual(save.params, ['scan-1', [], [], [], [], [], []]);
});

test('work: no findings still saves (an empty list clears old rows)', async () => {
  const db = fakeDb();

  await labWork(db, fakeNuclei(''))(SCAN);

  const [save] = savesOf(db, SAVE_FINDINGS);
  assert.deepEqual(save.params, ['scan-1', [], [], [], [], [], []]);
});

test('work: a nuclei failure keeps the ports and throws a PartialScanError', async () => {
  const db = fakeDb();

  await assert.rejects(
    labWork(db, fakeNuclei(new Error('nuclei timed out after 900s and was killed')))(SCAN),
    (err) => err instanceof PartialScanError && err.message === 'nuclei: nuclei timed out after 900s and was killed',
  );
  assert.equal(savesOf(db, SAVE_PORTS).length, 1, 'ports were saved');
  const saves = savesOf(db, SAVE_FINDINGS);
  assert.deepEqual(saves.map((c) => c.params), [['scan-1', [], [], [], [], [], []]], 'stale findings are cleared');
});

test('work: unparseable nuclei output is a nuclei failure too, and nothing half-parsed is saved', async () => {
  const db = fakeDb();

  await assert.rejects(labWork(db, fakeNuclei('{"template-id":"a","matched-at":"x"}\nnot json'))(SCAN), (err) =>
    err instanceof PartialScanError && /^nuclei: nuclei output line 2 is not JSON/.test(err.message));
  assert.deepEqual(savesOf(db, SAVE_FINDINGS).map((c) => c.params[1]), [[]]);
});

test('work: if clearing findings fails too, the nuclei error is still the one thrown', async () => {
  const db = fakeDb();
  const query = db.query.bind(db);
  db.query = async (sql, params) => {
    if (sql === SAVE_FINDINGS) throw new Error('db down');
    return query(sql, params);
  };

  await assert.rejects(labWork(db, fakeNuclei(new Error('boom')))(SCAN), { message: 'nuclei: boom' });
});

test('findingColumns turns findings into one array per column, nulls for missing fields', () => {
  const cols = findingColumns([
    { template_id: 't', name: 'N', severity: 'low', matched_at: 'http://x', matcher_name: '', description: null },
  ]);

  assert.deepEqual(cols, [['t'], ['N'], ['low'], ['http://x'], [''], [null]]);
});
