import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';

const okRedis = { ping: async () => 'PONG' };
const noQueue = { add: async () => { throw new Error('queue should not be used'); } };
const noCheck = async () => { throw new Error('checkOwnership should not be used'); };

const RECENT = [
  {
    id: '11111111-1111-4111-8111-111111111111',
    target_id: '22222222-2222-4222-8222-222222222222',
    target_value: 'lab.reconops.test',
    status: 'done',
    failure_reason: null,
    started_at: '2026-12-28T10:12:35.000Z',
    finished_at: '2026-12-28T10:17:16.000Z',
    created_at: '2026-12-28T10:12:35.000Z',
  },
];

// Fake db: the totals row as pg returns it (json columns already parsed), then the recent scans.
function fakeDb({ totals = {}, recent = [], error = null } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (error) throw error;
      if (sql.includes('AS targets_total')) {
        return {
          rows: [{
            targets_total: 0,
            targets_verified: 0,
            latest_scans: 0,
            scans_by_status: {},
            findings_by_severity: {},
            ...totals,
          }],
        };
      }
      if (sql.includes('AS target_value')) return { rows: recent };
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

function setup(dbOpts) {
  const db = fakeDb(dbOpts);
  const app = createApp({ db, redis: okRedis, scansQueue: noQueue, checkOwnership: noCheck });
  return { app, db };
}

test('GET /dashboard returns all-zero counts on an empty database', async () => {
  const { app } = setup();

  const res = await request(app).get('/dashboard');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, {
    targets: { total: 0, verified: 0 },
    scans: { total: 0, by_status: { queued: 0, running: 0, done: 0, partial: 0, failed: 0 } },
    findings: {
      total: 0,
      by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
      scans_counted: 0,
    },
    recent_scans: [],
  });
});

test('GET /dashboard fills in counts, totals and the recent scans', async () => {
  const { app } = setup({
    totals: {
      targets_total: 4,
      targets_verified: 1,
      latest_scans: 2,
      scans_by_status: { done: 8, failed: 1, running: 1 },
      findings_by_severity: { medium: 1, info: 18 },
    },
    recent: RECENT,
  });

  const res = await request(app).get('/dashboard');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body.targets, { total: 4, verified: 1 });
  assert.deepEqual(res.body.scans, {
    total: 10,
    by_status: { queued: 0, running: 1, done: 8, partial: 0, failed: 1 },
  });
  assert.equal(res.body.findings.total, 19);
  assert.equal(res.body.findings.scans_counted, 2);
  assert.deepEqual(Object.keys(res.body.findings.by_severity), ['critical', 'high', 'medium', 'low', 'info', 'unknown']);
  assert.equal(res.body.findings.by_severity.medium, 1);
  assert.deepEqual(res.body.recent_scans, RECENT);
});

test('GET /dashboard drops unknown keys instead of passing them through', async () => {
  const { app } = setup({
    totals: { scans_by_status: { done: 1, weird: 5 }, findings_by_severity: { info: 2, '<b>x</b>': 9 } },
  });

  const res = await request(app).get('/dashboard');

  assert.equal(res.body.scans.total, 1);
  assert.equal(res.body.findings.total, 2);
  assert.ok(!('weird' in res.body.scans.by_status));
  assert.ok(!('<b>x</b>' in res.body.findings.by_severity));
});

test('GET /dashboard counts findings only from each target\'s latest done/partial scan', async () => {
  const { app, db } = setup();

  await request(app).get('/dashboard');

  const totals = db.calls[0].sql;
  assert.match(totals, /SELECT DISTINCT ON \(target_id\) id/);
  assert.match(totals, /WHERE status IN \('done', 'partial'\)/);
  assert.match(totals, /ORDER BY target_id, finished_at DESC NULLS LAST/);
  assert.match(totals, /JOIN latest l ON l\.id = f\.scan_id/);
  assert.equal(db.calls.length, 2, 'two queries');
});

test('GET /dashboard asks for the 5 newest scans with their target', async () => {
  const { app, db } = setup();

  await request(app).get('/dashboard');

  assert.match(db.calls[1].sql, /JOIN targets t ON t\.id = s\.target_id/);
  assert.match(db.calls[1].sql, /ORDER BY s\.created_at DESC, s\.id\s+LIMIT 5/);
});

test('GET /dashboard returns 500 on a database error', async (t) => {
  t.mock.method(console, 'error', () => {});
  const { app } = setup({ error: new Error('connection reset') });

  const res = await request(app).get('/dashboard');

  assert.equal(res.status, 500);
  assert.deepEqual(res.body, { error: 'internal error' });
});
