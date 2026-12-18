import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';

const TARGET_ID = '33333333-3333-4333-8333-333333333333';
const TOKEN_RE = /^[0-9a-f]{32}$/;

const okRedis = { ping: async () => 'PONG' };
const noQueue = { add: async () => { throw new Error('queue should not be used'); } };

function row(overrides = {}) {
  return {
    id: TARGET_ID,
    value: 'example.com',
    type: 'domain',
    verification_token: 'a'.repeat(32),
    verification_method: null,
    verified_at: null,
    created_at: '2026-12-18T00:00:00.000Z',
    ...overrides,
  };
}

// Fake db: INSERT echoes the inserted values back like RETURNING *,
// SELECT returns `existing` (or nothing).
function fakeDb({ existing = null, insertError = null } = {}) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      if (sql.startsWith('INSERT INTO targets')) {
        if (insertError) throw insertError;
        const [value, type, verification_token] = params;
        return { rows: [row({ value, type, verification_token })] };
      }
      if (sql.startsWith('SELECT * FROM targets')) {
        return { rows: existing ? [existing] : [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

function setup(dbOpts) {
  const db = fakeDb(dbOpts);
  const app = createApp({ db, redis: okRedis, scansQueue: noQueue });
  return { app, db };
}

function quietly(fn) {
  return async (t) => {
    t.mock.method(console, 'error', () => {});
    await fn(t);
  };
}

// ---- POST /targets: validation ----

const badBodies = [
  ['no body', undefined, /value and type/],
  ['body is a JSON array', [{ value: 'example.com', type: 'domain' }], /value and type/],
  ['type is missing', { value: 'example.com' }, /type must be/],
  ['type is unknown', { value: 'example.com', type: 'url' }, /type must be/],
  ['value is missing', { type: 'domain' }, /value must be/],
  ['value is a number', { value: 42, type: 'domain' }, /value must be/],
  ['value is blank', { value: '   ', type: 'domain' }, /value must be/],
  ['domain has a scheme', { value: 'http://example.com', type: 'domain' }, /valid domain/],
  ['domain has a path', { value: 'example.com/x', type: 'domain' }, /valid domain/],
  ['domain is a single label', { value: 'localhost', type: 'domain' }, /valid domain/],
  ['domain is really an IP', { value: '10.0.0.1', type: 'domain' }, /valid domain/],
  ['ip is not an IP', { value: '10.0.0.256', type: 'ip' }, /valid IP/],
  ['ip is a domain', { value: 'example.com', type: 'ip' }, /valid IP/],
];

for (const [label, body, errorRe] of badBodies) {
  test(`POST /targets returns 400 when ${label}`, async () => {
    const { app, db } = setup();

    const req = request(app).post('/targets');
    const res = body === undefined ? await req : await req.send(body);

    assert.equal(res.status, 400);
    assert.match(res.body.error, errorRe);
    assert.equal(db.calls.length, 0, 'should not touch the database');
  });
}

test('POST /targets rejects cidr with a clear message', async () => {
  const { app, db } = setup();

  const res = await request(app).post('/targets').send({ value: '10.0.0.0/24', type: 'cidr' });

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, { error: 'CIDR targets are not supported yet' });
  assert.equal(db.calls.length, 0);
});

// ---- POST /targets: success ----

test('POST /targets creates a domain with a token and both instructions', async () => {
  const { app, db } = setup();

  const res = await request(app).post('/targets').send({ value: ' Example.COM ', type: 'domain' });

  assert.equal(res.status, 201);
  const token = res.body.verification_token;
  assert.match(token, TOKEN_RE);

  // Stored value is trimmed and lower-cased; the token sent to the db is the one returned.
  assert.deepEqual(db.calls[0].params, ['example.com', 'domain', token]);

  assert.equal(res.body.verified, false);
  assert.deepEqual(res.body.verification, {
    token,
    dns: { type: 'TXT', name: 'example.com', value: `reconops-verify=${token}` },
    http: { url: 'http://example.com/.well-known/reconops-verify.txt', body: token },
  });
});

test('POST /targets gives an ip only the HTTP instructions', async () => {
  const { app } = setup();

  const res = await request(app).post('/targets').send({ value: '203.0.113.7', type: 'ip' });

  assert.equal(res.status, 201);
  const token = res.body.verification_token;
  assert.deepEqual(res.body.verification, {
    token,
    http: { url: 'http://203.0.113.7/.well-known/reconops-verify.txt', body: token },
  });
});

test('POST /targets puts an IPv6 address in brackets in the URL', async () => {
  const { app } = setup();

  const res = await request(app).post('/targets').send({ value: '2001:DB8::1', type: 'ip' });

  assert.equal(res.status, 201);
  assert.equal(res.body.value, '2001:db8::1');
  assert.equal(
    res.body.verification.http.url,
    'http://[2001:db8::1]/.well-known/reconops-verify.txt',
  );
});

test('POST /targets generates a new token every time', async () => {
  const { app } = setup();

  const a = await request(app).post('/targets').send({ value: 'a.example.com', type: 'domain' });
  const b = await request(app).post('/targets').send({ value: 'b.example.com', type: 'domain' });

  assert.notEqual(a.body.verification_token, b.body.verification_token);
});

// ---- POST /targets: db errors ----

test('POST /targets returns 409 when the target already exists', async () => {
  const dup = Object.assign(new Error('duplicate key'), { code: '23505' });
  const { app } = setup({ insertError: dup });

  const res = await request(app).post('/targets').send({ value: 'example.com', type: 'domain' });

  assert.equal(res.status, 409);
  assert.deepEqual(res.body, { error: 'target already exists' });
});

test('POST /targets returns 500 on an unexpected database error', quietly(async () => {
  const { app } = setup({ insertError: new Error('connection reset') });

  const res = await request(app).post('/targets').send({ value: 'example.com', type: 'domain' });

  assert.equal(res.status, 500);
  assert.deepEqual(res.body, { error: 'internal error' });
}));

// ---- GET /targets/:id ----

test('GET /targets/:id returns 400 for a non-UUID id', async () => {
  const { app, db } = setup();

  const res = await request(app).get('/targets/not-a-uuid');

  assert.equal(res.status, 400);
  assert.equal(db.calls.length, 0);
});

test('GET /targets/:id returns 404 when the target does not exist', async () => {
  const { app, db } = setup();

  const res = await request(app).get(`/targets/${TARGET_ID}`);

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'target not found' });
  assert.deepEqual(db.calls[0].params, [TARGET_ID]);
});

test('GET /targets/:id returns verified: false when verified_at is null', async () => {
  const { app } = setup({ existing: row() });

  const res = await request(app).get(`/targets/${TARGET_ID}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.verified, false);
  assert.equal(res.body.verified_at, null);
  assert.equal(res.body.verification.token, 'a'.repeat(32));
});

test('GET /targets/:id returns verified: true when verified_at is set', async () => {
  const verifiedAt = '2026-12-18T12:00:00.000Z';
  const { app } = setup({ existing: row({ verification_method: 'dns', verified_at: verifiedAt }) });

  const res = await request(app).get(`/targets/${TARGET_ID}`);

  assert.equal(res.status, 200);
  assert.equal(res.body.verified, true);
  assert.equal(res.body.verified_at, verifiedAt);
  assert.equal(res.body.verification_method, 'dns');
});
