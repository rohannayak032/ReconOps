import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';

const TARGET_ID = '44444444-4444-4444-8444-444444444444';
const okRedis = { ping: async () => 'PONG' };
const noQueue = { add: async () => { throw new Error('queue should not be used'); } };
const noCheck = async () => { throw new Error('checkOwnership should not be used'); };

// The db does the sorting, so the fake returns rows in the order given and
// tests check the SQL asks for newest first.
const newer = {
  id: '55555555-5555-4555-8555-555555555555',
  value: 'new.example.com',
  type: 'domain',
  verification_method: 'http',
  verified_at: '2026-12-20T00:00:00.000Z',
  created_at: '2026-12-20T00:00:00.000Z',
};
const older = {
  id: TARGET_ID,
  value: '93.184.215.14',
  type: 'ip',
  verification_method: null,
  verified_at: null,
  created_at: '2026-12-10T00:00:00.000Z',
};

function scan(id, created_at, status = 'done') {
  return {
    id, target_id: TARGET_ID, status, failure_reason: null,
    started_at: created_at, finished_at: created_at, created_at,
  };
}

function fakeDb({ targets = [], scans = [], error = null } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (error) throw error;
      if (sql.startsWith('SELECT id, value, type')) return { rows: targets };
      if (sql.startsWith('SELECT id FROM targets')) {
        return { rows: targets.filter((t) => t.id === params[0]).map((t) => ({ id: t.id })) };
      }
      if (sql.startsWith('SELECT id, target_id, status')) return { rows: scans };
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

function setup(dbOpts) {
  const db = fakeDb(dbOpts);
  const app = createApp({ db, redis: okRedis, scansQueue: noQueue, checkOwnership: noCheck });
  return { app, db };
}

function quietly(fn) {
  return async (t) => {
    t.mock.method(console, 'error', () => {});
    await fn(t);
  };
}

// ---- GET /targets ----

test('GET /targets returns an empty list when there are no targets', async () => {
  const { app } = setup();

  const res = await request(app).get('/targets');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, []);
});

test('GET /targets lists targets newest first with verified true/false', async () => {
  const { app, db } = setup({ targets: [newer, older] });

  const res = await request(app).get('/targets');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body.map((t) => [t.value, t.verified]), [
    ['new.example.com', true],
    ['93.184.215.14', false],
  ]);
  assert.match(db.calls[0].sql, /ORDER BY created_at DESC, id/);
  assert.match(db.calls[0].sql, /LIMIT 200/);
});

test('GET /targets does not include the token or verification instructions', async () => {
  const { app, db } = setup({ targets: [newer] });

  const res = await request(app).get('/targets');

  assert.doesNotMatch(db.calls[0].sql, /\*|verification_token/);
  assert.equal(res.body[0].verification_token, undefined);
  assert.equal(res.body[0].verification, undefined);
});

test('GET /targets returns 500 on a database error', quietly(async () => {
  const { app } = setup({ error: new Error('connection reset') });

  const res = await request(app).get('/targets');

  assert.equal(res.status, 500);
  assert.deepEqual(res.body, { error: 'internal error' });
}));

// ---- GET /targets/:id/scans ----

test('GET /targets/:id/scans returns 400 for a non-UUID id', async () => {
  const { app, db } = setup();

  const res = await request(app).get('/targets/not-a-uuid/scans');

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, { error: 'id must be a UUID' });
  assert.equal(db.calls.length, 0);
});

test('GET /targets/:id/scans returns 404 when the target does not exist', async () => {
  const { app, db } = setup();

  const res = await request(app).get(`/targets/${TARGET_ID}/scans`);

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'target not found' });
  assert.equal(db.calls.length, 1, 'should not query scans');
});

test('GET /targets/:id/scans returns an empty list for a target with no scans', async () => {
  const { app } = setup({ targets: [older] });

  const res = await request(app).get(`/targets/${TARGET_ID}/scans`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, []);
});

test("GET /targets/:id/scans returns that target's scans newest first", async () => {
  const scans = [
    scan('66666666-6666-4666-8666-666666666666', '2026-12-21T00:00:00.000Z', 'running'),
    scan('77777777-7777-4777-8777-777777777777', '2026-12-11T00:00:00.000Z'),
  ];
  const { app, db } = setup({ targets: [older], scans });

  const res = await request(app).get(`/targets/${TARGET_ID}/scans`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, scans);
  const query = db.calls[1];
  assert.match(query.sql, /WHERE target_id = \$1 ORDER BY created_at DESC, id LIMIT 200/);
  assert.deepEqual(query.params, [TARGET_ID]);
});

test('GET /targets/:id/scans returns 500 on a database error', quietly(async () => {
  const { app } = setup({ error: new Error('connection reset') });

  const res = await request(app).get(`/targets/${TARGET_ID}/scans`);

  assert.equal(res.status, 500);
  assert.deepEqual(res.body, { error: 'internal error' });
}));

// ---- GET /targets/:id/issues ----

function issuesDb({ targetExists = true, issues = [] } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.startsWith('SELECT id FROM targets')) return { rows: targetExists ? [{ id: params[0] }] : [] };
      if (sql.includes('FROM issues WHERE target_id')) return { rows: issues };
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

function setupIssues(dbOpts) {
  const db = issuesDb(dbOpts);
  return { app: createApp({ db, redis: okRedis, scansQueue: noQueue, checkOwnership: noCheck }), db };
}

test('GET /targets/:id/issues returns 400 for a non-UUID id', async () => {
  const { app, db } = setupIssues();

  const res = await request(app).get('/targets/nope/issues');

  assert.equal(res.status, 400);
  assert.equal(db.calls.length, 0);
});

test('GET /targets/:id/issues returns 404 when the target does not exist', async () => {
  const { app, db } = setupIssues({ targetExists: false });

  const res = await request(app).get(`/targets/${TARGET_ID}/issues`);

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'target not found' });
  assert.equal(db.calls.length, 1);
});

test("GET /targets/:id/issues returns the target's issues, open first, then by severity", async () => {
  const issues = [
    { id: '1', name: 'A', severity: 'medium', status: 'open' },
    { id: '2', name: 'B', severity: 'critical', status: 'fixed' },
  ];
  const { app, db } = setupIssues({ issues });

  const res = await request(app).get(`/targets/${TARGET_ID}/issues`);

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, issues);
  const { sql, params } = db.calls[1];
  assert.deepEqual(params, [TARGET_ID]);
  assert.match(sql, /ORDER BY status = 'open' DESC,\s+array_position\(ARRAY\['critical', 'high', 'medium', 'low', 'info', 'unknown'\], severity\),\s+last_seen_at DESC/);
  assert.match(sql, /LIMIT 200/);
});
