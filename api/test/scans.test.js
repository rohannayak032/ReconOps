import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';

const TARGET_ID = '11111111-1111-4111-8111-111111111111';
const SCAN_ID = '22222222-2222-4222-8222-222222222222';
const SCAN_ROW = {
  id: SCAN_ID,
  target_id: TARGET_ID,
  status: 'queued',
  started_at: null,
  finished_at: null,
  created_at: '2026-12-14T00:00:00.000Z',
};

const okRedis = { ping: async () => 'PONG' };

// Fake db that answers by SQL statement and records every call.
// The target is verified unless `verifiedAt: null` is passed.
function fakeDb({ targetExists = true, verifiedAt = '2026-12-18T12:00:00.000Z', insertError = null } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.startsWith('SELECT verified_at FROM targets')) {
        return { rows: targetExists ? [{ verified_at: verifiedAt }] : [] };
      }
      if (sql.startsWith('INSERT INTO scans')) {
        if (insertError) throw insertError;
        return { rows: [SCAN_ROW] };
      }
      if (sql.startsWith('DELETE FROM scans')) {
        return { rows: [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

function fakeQueue({ fail = false } = {}) {
  const jobs = [];
  return {
    jobs,
    async add(name, data, opts) {
      if (fail) throw new Error('redis down');
      jobs.push({ name, data, opts });
      return { id: opts?.jobId };
    },
  };
}

function setup(dbOpts, queueOpts) {
  const db = fakeDb(dbOpts);
  const scansQueue = fakeQueue(queueOpts);
  const app = createApp({ db, redis: okRedis, scansQueue });
  return { app, db, scansQueue };
}

// Silence the expected console.error output from failure paths.
function quietly(fn) {
  return async (t) => {
    t.mock.method(console, 'error', () => {});
    await fn(t);
  };
}

const badBodies = [
  ['no body', undefined],
  ['empty object', {}],
  ['targetId is a number', { targetId: 42 }],
  ['targetId is null', { targetId: null }],
  ['targetId is not a UUID', { targetId: 'not-a-uuid' }],
  ['targetId is a UUID with extra text', { targetId: `${TARGET_ID}x` }],
  ['body is a JSON array', [TARGET_ID]],
];

for (const [label, body] of badBodies) {
  test(`POST /scans returns 400 when ${label}`, async () => {
    const { app, db, scansQueue } = setup();

    const req = request(app).post('/scans');
    const res = body === undefined ? await req : await req.send(body);

    assert.equal(res.status, 400);
    assert.match(res.body.error, /targetId/);
    assert.equal(db.calls.length, 0, 'should not touch the database');
    assert.equal(scansQueue.jobs.length, 0, 'should not enqueue');
  });
}

test('POST /scans returns 400 for malformed JSON', async () => {
  const { app, db } = setup();

  const res = await request(app)
    .post('/scans')
    .set('Content-Type', 'application/json')
    .send('{"targetId": ');

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, { error: 'invalid JSON body' });
  assert.equal(db.calls.length, 0);
});

test('POST /scans returns 404 when the target does not exist', async () => {
  const { app, db, scansQueue } = setup({ targetExists: false });

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID });

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'target not found' });
  assert.equal(db.calls.length, 1, 'only the existence check runs');
  assert.deepEqual(db.calls[0].params, [TARGET_ID]);
  assert.equal(scansQueue.jobs.length, 0);
});

test('POST /scans returns 403 and enqueues nothing when the target is not verified', async () => {
  const { app, db, scansQueue } = setup({ verifiedAt: null });

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID });

  assert.equal(res.status, 403);
  assert.deepEqual(res.body, { error: 'target is not verified' });
  assert.equal(db.calls.length, 1, 'only the target lookup runs, no scan row is created');
  assert.equal(scansQueue.jobs.length, 0);
});

test('POST /scans returns 404 when the target is deleted before the insert', async () => {
  const fkError = Object.assign(new Error('fk violation'), { code: '23503' });
  const { app, scansQueue } = setup({ insertError: fkError });

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID });

  assert.equal(res.status, 404);
  assert.equal(scansQueue.jobs.length, 0);
});

test('POST /scans returns 202 with the scan and enqueues only {scanId}', async () => {
  const { app, db, scansQueue } = setup();

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID });

  assert.equal(res.status, 202);
  assert.deepEqual(res.body, SCAN_ROW);

  assert.ok(db.calls.some((c) => c.sql.startsWith('INSERT INTO scans') && c.params[0] === TARGET_ID));

  assert.equal(scansQueue.jobs.length, 1);
  const [job] = scansQueue.jobs;
  assert.deepEqual(job.data, { scanId: SCAN_ID });
  assert.equal(job.opts.jobId, SCAN_ID, 'jobId = scanId so duplicates are ignored');
  assert.equal(job.opts.attempts, 3);
});

test('POST /scans accepts an upper-case UUID', async () => {
  const { app } = setup();

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID.toUpperCase() });

  assert.equal(res.status, 202);
});

test('POST /scans returns 503 and deletes the row when enqueueing fails', quietly(async () => {
  const { app, db } = setup({}, { fail: true });

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID });

  assert.equal(res.status, 503);
  const del = db.calls.find((c) => c.sql.startsWith('DELETE FROM scans'));
  assert.ok(del, 'orphaned scan row should be deleted');
  assert.deepEqual(del.params, [SCAN_ID]);
}));

test('POST /scans returns 500 on an unexpected database error', quietly(async () => {
  const { app } = setup({ insertError: new Error('connection reset') });

  const res = await request(app).post('/scans').send({ targetId: TARGET_ID });

  assert.equal(res.status, 500);
  assert.deepEqual(res.body, { error: 'internal error' });
}));

// ---- GET /scans/:id ----

const PORTS = [
  { port: 80, protocol: 'tcp', state: 'open', service: 'http', product: 'nginx', version: null },
  { port: 443, protocol: 'tcp', state: 'closed', service: 'https', product: null, version: null },
];

const FINDINGS = [
  {
    template_id: 'prometheus-metrics', name: 'Prometheus Metrics - Detect', severity: 'medium',
    matched_at: 'http://172.19.0.3:80/metrics', matcher_name: '', description: 'Prometheus metrics page was detected.',
  },
  {
    template_id: 'tech-detect', name: 'Wappalyzer Technology Detection', severity: 'info',
    matched_at: 'http://172.19.0.3:80', matcher_name: 'nginx', description: null,
  },
];

// Fake db for reads: a scan (or none), its ports and its findings.
function readDb({ scan = SCAN_ROW, ports = PORTS, findings = FINDINGS } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.startsWith('SELECT * FROM scans')) return { rows: scan ? [scan] : [] };
      if (sql.includes('FROM scan_ports')) return { rows: ports };
      if (sql.includes('FROM scan_findings')) return { rows: findings };
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

const appWith = (db) => createApp({ db, redis: okRedis, scansQueue: fakeQueue() });

test('GET /scans/:id returns the scan with its ports', async () => {
  const db = readDb();

  const res = await request(appWith(db)).get(`/scans/${SCAN_ID}`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { ...SCAN_ROW, ports: PORTS, findings: FINDINGS });
  const portsQuery = db.calls.find((c) => c.sql.includes('FROM scan_ports'));
  assert.deepEqual(portsQuery.params, [SCAN_ID]);
  assert.match(portsQuery.sql, /ORDER BY protocol, port/);
});

test('GET /scans/:id returns empty ports and findings lists for a scan without results', async () => {
  const res = await request(appWith(readDb({ ports: [], findings: [] }))).get(`/scans/${SCAN_ID}`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body.ports, []);
  assert.deepEqual(res.body.findings, []);
});

test('GET /scans/:id asks for findings most severe first, then by template and URL', async () => {
  const db = readDb();

  await request(appWith(db)).get(`/scans/${SCAN_ID}`);

  const query = db.calls.find((c) => c.sql.includes('FROM scan_findings'));
  assert.deepEqual(query.params, [SCAN_ID]);
  assert.match(
    query.sql,
    /ORDER BY array_position\(ARRAY\['critical', 'high', 'medium', 'low', 'info', 'unknown'\], severity\),\s+template_id, matched_at, matcher_name/,
  );
});

test('GET /scans/:id returns a partial scan with its reason, ports and findings', async () => {
  const partial = {
    ...SCAN_ROW,
    status: 'partial',
    finished_at: '2026-12-14T00:10:00.000Z',
    failure_reason: 'nuclei: nuclei timed out after 900s and was killed',
  };

  const res = await request(appWith(readDb({ scan: partial, findings: [] }))).get(`/scans/${SCAN_ID}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.status, 'partial');
  assert.equal(res.body.failure_reason, 'nuclei: nuclei timed out after 900s and was killed');
  assert.deepEqual(res.body.ports, PORTS);
  assert.deepEqual(res.body.findings, []);
});

test('GET /scans/:id returns 400 for a non-UUID id', async () => {
  const db = readDb();

  const res = await request(appWith(db)).get('/scans/not-a-uuid');

  assert.equal(res.status, 400);
  assert.equal(db.calls.length, 0);
});

test('GET /scans/:id returns 404 for an unknown scan, without reading ports', async () => {
  const db = readDb({ scan: null });

  const res = await request(appWith(db)).get(`/scans/${SCAN_ID}`);

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'scan not found' });
  assert.equal(db.calls.length, 1);
});
