import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';

const okDb = { query: async () => ({ rows: [{ '?column?': 1 }] }) };
const okRedis = { ping: async () => 'PONG' };
const badDb = { query: async () => { throw new Error('connection refused'); } };
const badRedis = { ping: async () => { throw new Error('connection refused'); } };
const unusedQueue = { add: async () => { throw new Error('not used by /health'); } };

// Silence the expected console.error output from failing checks.
function quietly(fn) {
  return async (t) => {
    t.mock.method(console, 'error', () => {});
    await fn(t);
  };
}

test('GET /health returns 200 when postgres and redis are up', async () => {
  const app = createApp({ db: okDb, redis: okRedis, scansQueue: unusedQueue });

  const res = await request(app).get('/health');

  assert.equal(res.status, 200);
  assert.deepEqual(res.body, {
    status: 'ok',
    checks: { postgres: 'ok', redis: 'ok' },
  });
});

test('GET /health returns 503 when postgres is down', quietly(async () => {
  const app = createApp({ db: badDb, redis: okRedis, scansQueue: unusedQueue });

  const res = await request(app).get('/health');

  assert.equal(res.status, 503);
  assert.deepEqual(res.body, {
    status: 'error',
    checks: { postgres: 'error', redis: 'ok' },
  });
}));

test('GET /health returns 503 when redis is down', quietly(async () => {
  const app = createApp({ db: okDb, redis: badRedis, scansQueue: unusedQueue });

  const res = await request(app).get('/health');

  assert.equal(res.status, 503);
  assert.deepEqual(res.body, {
    status: 'error',
    checks: { postgres: 'ok', redis: 'error' },
  });
}));
