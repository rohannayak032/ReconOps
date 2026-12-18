import { test } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { createTargetPolicy } from '../src/target-policy.js';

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
// UPDATE behaves like RETURNING * on `existing`, unless `deletedBeforeUpdate`.
function fakeDb({ existing = null, insertError = null, deletedBeforeUpdate = false } = {}) {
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
      if (sql.startsWith('UPDATE targets SET verified_at')) {
        if (deletedBeforeUpdate) return { rows: [] };
        const [, verification_method] = params;
        return {
          rows: [{ ...existing, verification_method, verified_at: '2026-12-18T12:00:00.000Z' }],
        };
      }
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

// Fake checkOwnership: records its calls and returns `result` (or throws it).
function fakeCheck(result = true) {
  const calls = [];
  const fn = async (target, method) => {
    calls.push({ target, method });
    if (result instanceof Error) throw result;
    return result;
  };
  fn.calls = calls;
  return fn;
}

function setup(dbOpts, checkResult, targetPolicy) {
  const db = fakeDb(dbOpts);
  const checkOwnership = fakeCheck(checkResult);
  const app = createApp({ db, redis: okRedis, scansQueue: noQueue, checkOwnership, targetPolicy });
  return { app, db, checkOwnership };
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

  const res = await request(app).post('/targets').send({ value: '93.184.215.14', type: 'ip' });

  assert.equal(res.status, 201);
  const token = res.body.verification_token;
  assert.deepEqual(res.body.verification, {
    token,
    http: { url: 'http://93.184.215.14/.well-known/reconops-verify.txt', body: token },
  });
});

test('POST /targets puts an IPv6 address in brackets in the URL', async () => {
  const { app } = setup();

  const res = await request(app).post('/targets').send({ value: '2606:4700:4700::1111', type: 'ip' });

  assert.equal(res.status, 201);
  assert.equal(res.body.value, '2606:4700:4700::1111');
  assert.equal(
    res.body.verification.http.url,
    'http://[2606:4700:4700::1111]/.well-known/reconops-verify.txt',
  );
});

test('POST /targets generates a new token every time', async () => {
  const { app } = setup();

  const a = await request(app).post('/targets').send({ value: 'a.example.com', type: 'domain' });
  const b = await request(app).post('/targets').send({ value: 'b.example.com', type: 'domain' });

  assert.notEqual(a.body.verification_token, b.body.verification_token);
});

// ---- POST /targets: private / reserved IPs ----

const privateTargets = [
  '127.0.0.1',
  '10.0.0.5',
  '172.16.0.1',
  '192.168.1.1',
  '169.254.169.254',
  '100.64.0.1',
  '224.0.0.1',
  '0.0.0.0',
  '::1',
  'fd00::1',
  'fe80::1',
  '::ffff:127.0.0.1',
];

for (const ip of privateTargets) {
  test(`POST /targets rejects private or reserved ip ${ip}`, async () => {
    const { app, db } = setup();

    const res = await request(app).post('/targets').send({ value: ip, type: 'ip' });

    assert.equal(res.status, 400);
    assert.deepEqual(res.body, { error: 'private or reserved IP addresses are not allowed' });
    assert.equal(db.calls.length, 0);
  });
}

test('POST /targets accepts a private ip listed in ALLOWED_PRIVATE_TARGETS', async () => {
  const { app } = setup({}, true, createTargetPolicy('192.168.56.10'));

  const ok = await request(app).post('/targets').send({ value: '192.168.56.10', type: 'ip' });
  const other = await request(app).post('/targets').send({ value: '192.168.56.11', type: 'ip' });

  assert.equal(ok.status, 201);
  assert.equal(other.status, 400, 'only the listed address is an exception');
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

// ---- POST /targets/:id/verify ----

const verifyUrl = `/targets/${TARGET_ID}/verify`;
const isUpdate = (c) => c.sql.startsWith('UPDATE targets');

test('POST /targets/:id/verify returns 400 for a non-UUID id', async () => {
  const { app, db, checkOwnership } = setup({ existing: row() });

  const res = await request(app).post('/targets/nope/verify').send({ method: 'dns' });

  assert.equal(res.status, 400);
  assert.equal(db.calls.length, 0);
  assert.equal(checkOwnership.calls.length, 0);
});

const badMethods = [
  ['no body', undefined],
  ['method is missing', {}],
  ['method is unknown', { method: 'smtp' }],
  ['method is upper-case', { method: 'DNS' }],
  ['method is not a string', { method: ['dns'] }],
];

for (const [label, body] of badMethods) {
  test(`POST /targets/:id/verify returns 400 when ${label}`, async () => {
    const { app, db, checkOwnership } = setup({ existing: row() });

    const req = request(app).post(verifyUrl);
    const res = body === undefined ? await req : await req.send(body);

    assert.equal(res.status, 400);
    assert.match(res.body.error, /method must be/);
    assert.equal(db.calls.length, 0);
    assert.equal(checkOwnership.calls.length, 0);
  });
}

test('POST /targets/:id/verify returns 404 when the target does not exist', async () => {
  const { app, checkOwnership } = setup();

  const res = await request(app).post(verifyUrl).send({ method: 'dns' });

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'target not found' });
  assert.equal(checkOwnership.calls.length, 0);
});

test('POST /targets/:id/verify returns 400 for dns on an ip target', async () => {
  const { app, db, checkOwnership } = setup({ existing: row({ value: '93.184.215.14', type: 'ip' }) });

  const res = await request(app).post(verifyUrl).send({ method: 'dns' });

  assert.equal(res.status, 400);
  assert.deepEqual(res.body, { error: 'dns verification is only for domains' });
  assert.equal(checkOwnership.calls.length, 0);
  assert.ok(!db.calls.some(isUpdate));
});

test('POST /targets/:id/verify allows http on an ip target', async () => {
  const target = row({ value: '93.184.215.14', type: 'ip' });
  const { app } = setup({ existing: target });

  const res = await request(app).post(verifyUrl).send({ method: 'http' });

  assert.equal(res.status, 200);
  assert.equal(res.body.verified, true);
});

for (const method of ['dns', 'http']) {
  test(`POST /targets/:id/verify marks the target verified when the ${method} check passes`, async () => {
    const target = row();
    const { app, db, checkOwnership } = setup({ existing: target }, true);

    const res = await request(app).post(verifyUrl).send({ method });

    assert.equal(res.status, 200);
    assert.equal(res.body.id, TARGET_ID);
    assert.equal(res.body.verified, true);
    assert.equal(res.body.verification_method, method);
    assert.equal(res.body.verified_at, '2026-12-18T12:00:00.000Z');

    assert.deepEqual(checkOwnership.calls, [{ target, method }]);
    const update = db.calls.find(isUpdate);
    assert.ok(update, 'should update the row');
    assert.match(update.sql, /verified_at = now\(\)/);
    assert.deepEqual(update.params, [TARGET_ID, method]);
  });
}

test('POST /targets/:id/verify returns 422 and changes nothing when the check fails', async () => {
  const { app, db } = setup({ existing: row() }, false);

  const res = await request(app).post(verifyUrl).send({ method: 'dns' });

  assert.equal(res.status, 422);
  assert.deepEqual(res.body, { verified: false });
  assert.ok(!db.calls.some(isUpdate), 'should not update the row');
});

test('POST /targets/:id/verify treats a truthy non-true result as a failure', async () => {
  const { app, db } = setup({ existing: row() }, 'yes');

  const res = await request(app).post(verifyUrl).send({ method: 'dns' });

  assert.equal(res.status, 422);
  assert.ok(!db.calls.some(isUpdate));
});

test('POST /targets/:id/verify returns 500 when the check throws', quietly(async () => {
  const { app, db } = setup({ existing: row() }, new Error('not implemented'));

  const res = await request(app).post(verifyUrl).send({ method: 'http' });

  assert.equal(res.status, 500);
  assert.deepEqual(res.body, { error: 'internal error' });
  assert.ok(!db.calls.some(isUpdate));
}));

test('POST /targets/:id/verify returns 404 if the target is deleted during the check', async () => {
  const { app } = setup({ existing: row(), deletedBeforeUpdate: true }, true);

  const res = await request(app).post(verifyUrl).send({ method: 'dns' });

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, { error: 'target not found' });
});
