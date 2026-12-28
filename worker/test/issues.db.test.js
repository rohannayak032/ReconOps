// The issue sync rules against a real Postgres. Skipped unless
// TEST_DATABASE_URL is set (CI's migrations job sets it). The tests never use
// that database itself: they create a fresh one next to it, apply every
// migration in api/db/migrations, and drop it at the end.
//
//   TEST_DATABASE_URL=postgres://user:pass@localhost:5432/postgres npm run test:db
import { after, before, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import pg from 'pg';
import { syncPendingIssues, syncScanIssues } from '../src/issues.js';

const { TEST_DATABASE_URL } = process.env;
const MIGRATIONS = new URL('../../api/db/migrations/', import.meta.url);

describe('issue sync (Postgres)', { skip: !TEST_DATABASE_URL && 'TEST_DATABASE_URL not set' }, () => {
  const dbName = `reconops_issues_test_${randomBytes(4).toString('hex')}`;
  let admin;
  let db;

  before(async () => {
    admin = new pg.Client({ connectionString: TEST_DATABASE_URL });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${dbName}`);
    const url = new URL(TEST_DATABASE_URL);
    url.pathname = `/${dbName}`;
    db = new pg.Pool({ connectionString: url.href });
    // The Up part of every migration, in order (what node-pg-migrate runs).
    for (const file of readdirSync(MIGRATIONS).filter((f) => f.endsWith('.sql')).sort()) {
      const sql = readFileSync(new URL(file, MIGRATIONS), 'utf8');
      await db.query(sql.split('-- Down Migration')[0]);
    }
  });

  after(async () => {
    await db?.end();
    await admin?.query(`DROP DATABASE IF EXISTS ${dbName}`);
    await admin?.end();
  });

  beforeEach(async () => {
    await db.query('TRUNCATE targets CASCADE');
  });

  // ---- helpers ----

  let minute = 0;
  // Scans get increasing created_at times, one minute apart, in call order.
  const nextTime = () => new Date(Date.UTC(2026, 11, 1, 0, minute++)).toISOString();

  async function target(value = 'lab.reconops.test', type = 'domain') {
    const { rows } = await db.query(
      `INSERT INTO targets (value, type, verification_token, verified_at)
       VALUES ($1, $2, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', now()) RETURNING id`,
      [value, type],
    );
    return rows[0].id;
  }

  /** A finished scan with these findings: [matched_at] or [{ matched_at, template_id, ... }]. */
  async function scan(targetId, status, findings = [], createdAt = nextTime()) {
    const { rows } = await db.query(
      `INSERT INTO scans (target_id, status, created_at, started_at, finished_at)
       VALUES ($1, $2, $3, $3, $3) RETURNING id`,
      [targetId, status, createdAt],
    );
    const id = rows[0].id;
    for (const f of findings) {
      const row = typeof f === 'string' ? { matched_at: f } : f;
      await db.query(
        `INSERT INTO scan_findings (scan_id, template_id, name, severity, matched_at, matcher_name)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [id, row.template_id ?? 'tpl', row.name ?? 'A problem', row.severity ?? 'info', row.matched_at, row.matcher_name ?? ''],
      );
    }
    return id;
  }

  async function issues(targetId) {
    const { rows } = await db.query(
      `SELECT matched_at, name, severity, status, fixed_at, first_seen_scan_id, last_seen_scan_id
         FROM issues WHERE target_id = $1 ORDER BY matched_at`,
      [targetId],
    );
    return rows;
  }

  const quiet = { log: () => {} };
  const sync = () => syncPendingIssues(db, quiet);

  // ---- the rules ----

  test('two runs that find the same thing produce one issue', async () => {
    const t = await target();
    const s1 = await scan(t, 'done', ['http://lab.reconops.test:80/metrics']);
    const s2 = await scan(t, 'done', ['http://lab.reconops.test:80/metrics']);

    assert.equal(await sync(), 2);

    const rows = await issues(t);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].status, 'open');
    assert.equal(rows[0].first_seen_scan_id, s1);
    assert.equal(rows[0].last_seen_scan_id, s2);
    assert.equal(rows[0].matched_at, 'http://lab.reconops.test/metrics');
  });

  test('backfill: old IP findings and new hostname findings are the same issues, none falsely fixed', async () => {
    const t = await target();
    // What the real lab history looks like: the IP changed between restarts,
    // then the worker started storing the hostname.
    const places = ['', '/metrics', '/robots.txt'];
    await scan(t, 'done', places.map((p) => `http://172.19.0.3:80${p}`));
    await scan(t, 'done', places.map((p) => `http://172.18.0.3:80${p}`));
    const latest = await scan(t, 'done', places.map((p) => `http://lab.reconops.test:80${p}`));

    await sync();

    const rows = await issues(t);
    assert.equal(rows.length, 3, 'one issue per problem, not one per spelling');
    assert.ok(rows.every((r) => r.status === 'open' && r.fixed_at === null), 'nothing fixed');
    assert.ok(rows.every((r) => r.last_seen_scan_id === latest));
    assert.deepEqual(rows.map((r) => r.matched_at), [
      'http://lab.reconops.test',
      'http://lab.reconops.test/metrics',
      'http://lab.reconops.test/robots.txt',
    ]);
  });

  test('a done scan that no longer finds an issue marks it fixed, as of that scan', async () => {
    const t = await target();
    await scan(t, 'done', ['http://lab.reconops.test/a', 'http://lab.reconops.test/b']);
    const s2At = nextTime();
    await scan(t, 'done', ['http://lab.reconops.test/a'], s2At);

    await sync();

    const [a, b] = await issues(t);
    assert.equal(a.status, 'open');
    assert.equal(b.status, 'fixed');
    assert.equal(b.fixed_at.toISOString(), s2At);
  });

  test('a done scan with no findings fixes every open issue', async () => {
    const t = await target();
    await scan(t, 'done', ['http://lab.reconops.test/a', 'http://lab.reconops.test/b']);
    await scan(t, 'done', []);

    await sync();

    assert.deepEqual((await issues(t)).map((r) => r.status), ['fixed', 'fixed']);
  });

  test('a partial scan never fixes anything, but what it did find still counts', async () => {
    const t = await target();
    await scan(t, 'done', ['http://lab.reconops.test/a', 'http://lab.reconops.test/b']);
    const partial = await scan(t, 'partial', ['http://lab.reconops.test/a', 'http://lab.reconops.test/c']);
    await scan(t, 'partial', []); // Nuclei failed outright: no findings at all

    await sync();

    const rows = await issues(t);
    assert.deepEqual(rows.map((r) => [r.matched_at, r.status]), [
      ['http://lab.reconops.test/a', 'open'],
      ['http://lab.reconops.test/b', 'open'],
      ['http://lab.reconops.test/c', 'open'],
    ]);
    assert.equal(rows[2].first_seen_scan_id, partial);
  });

  test('an issue that comes back is reopened, keeping when it was first seen', async () => {
    const t = await target();
    const s1 = await scan(t, 'done', ['http://lab.reconops.test/a']);
    await scan(t, 'done', []);
    await sync();
    assert.equal((await issues(t))[0].status, 'fixed');

    const s3 = await scan(t, 'done', ['http://172.19.0.3:80/a/']); // and in the old spelling
    await sync();

    const [row] = await issues(t);
    assert.equal(row.status, 'open');
    assert.equal(row.fixed_at, null);
    assert.equal(row.first_seen_scan_id, s1);
    assert.equal(row.last_seen_scan_id, s3);
  });

  test('failed scans are ignored', async () => {
    const t = await target();
    await scan(t, 'done', ['http://lab.reconops.test/a']);
    await scan(t, 'failed', []);

    assert.equal(await sync(), 1);
    assert.equal((await issues(t))[0].status, 'open');
  });

  test('syncing is idempotent: a scan is folded in once', async () => {
    const t = await target();
    const s1 = await scan(t, 'done', ['http://lab.reconops.test/a']);

    assert.equal(await sync(), 1);
    assert.equal(await sync(), 0);
    assert.deepEqual(await syncScanIssues(db, s1), { synced: false });
    assert.equal((await issues(t)).length, 1);
  });

  test('the newest scan decides name and severity', async () => {
    const t = await target();
    await scan(t, 'done', [{ matched_at: 'http://lab.reconops.test/a', name: 'Old name', severity: 'low' }]);
    await scan(t, 'done', [{ matched_at: 'http://lab.reconops.test/a', name: 'New name', severity: 'high' }]);

    await sync();

    const [row] = await issues(t);
    assert.equal(row.name, 'New name');
    assert.equal(row.severity, 'high');
  });

  test('an older scan that finishes late cannot fix or rewind what a newer scan saw', async () => {
    const t = await target();
    const olderAt = nextTime();
    const newerAt = nextTime();
    // The newer scan finishes (and syncs) first...
    const newer = await scan(t, 'done', [{ matched_at: 'http://lab.reconops.test/a', name: 'New' }], newerAt);
    await syncScanIssues(db, newer);
    // ...then the older one, which also saw /b (gone by the newer scan) and not /a.
    const older = await scan(t, 'done', ['http://lab.reconops.test/b'], olderAt);
    await syncScanIssues(db, older);

    const [a, b] = await issues(t);
    assert.equal(a.status, 'open', 'the older scan does not fix what the newer one saw');
    assert.equal(a.last_seen_scan_id, newer);
    assert.equal(a.name, 'New');
    assert.equal(b.status, 'fixed', 'gone by the time of the newer scan');
    assert.equal(b.fixed_at.toISOString(), newerAt);
    assert.equal(b.first_seen_scan_id, older);
  });

  test('issues belong to their target: the same finding on two targets is two issues', async () => {
    const t1 = await target('a.example.com');
    const t2 = await target('b.example.com');
    await scan(t1, 'done', ['http://10.0.0.1/x']);
    await scan(t2, 'done', ['http://10.0.0.1/x']);

    await sync();

    assert.equal((await issues(t1))[0].matched_at, 'http://a.example.com/x');
    assert.equal((await issues(t2))[0].matched_at, 'http://b.example.com/x');
  });
});
