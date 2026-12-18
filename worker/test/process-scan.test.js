import { test } from 'node:test';
import assert from 'node:assert/strict';
import { UnrecoverableError, WaitingError } from 'bullmq';
import { NOT_VERIFIED, PartialScanError, failureReason, processScan } from '../src/process-scan.js';

const SCAN_ID = '22222222-2222-4222-8222-222222222222';

// In-memory scans table that applies the same guards as the real SQL.
// The scan's target is verified unless `{ verified: false }` is passed.
function fakeDb(initial, { verified = true } = {}) {
  const rows = new Map(initial ? [[initial.id, { ...initial }]] : []);
  const update = (id, allowed, patch) => {
    const row = rows.get(id);
    if (!row || !allowed.includes(row.status)) return { rows: [] };
    Object.assign(row, patch(row));
    return { rows: [{ ...row }] };
  };
  return {
    rows,
    calls: [],
    async query(sql, [id, reason]) {
      this.calls.push(sql);
      if (sql.includes('JOIN targets')) {
        const row = rows.get(id);
        return { rows: row ? [{ status: row.status, verified_at: verified ? 'T0' : null }] : [] };
      }
      if (sql.includes("SET status = 'running'")) {
        return update(id, ['queued', 'running'], (r) => ({ status: 'running', started_at: r.started_at ?? 'T1' }));
      }
      if (sql.includes("SET status = 'done'")) {
        return update(id, ['running'], () => ({ status: 'done', finished_at: 'T2' }));
      }
      if (sql.includes("SET status = 'partial'")) {
        return update(id, ['running'], () => ({
          status: 'partial', finished_at: 'T2', failure_reason: reason,
        }));
      }
      if (sql.includes("SET status = 'failed'")) {
        return update(id, ['queued', 'running'], () => ({
          status: 'failed', finished_at: 'T2', failure_reason: reason,
        }));
      }
      if (sql.startsWith('SELECT')) {
        return { rows: rows.has(id) ? [{ ...rows.get(id) }] : [] };
      }
      throw new Error(`unexpected query: ${sql}`);
    },
  };
}

const job = (attemptsMade = 0, attempts = 3) => ({
  id: 'job-1', data: { scanId: SCAN_ID }, attemptsMade, opts: { attempts },
});
const queued = () => ({ id: SCAN_ID, status: 'queued', started_at: null, finished_at: null });
const deps = (db, work = async () => {}) => ({ db, work, log: () => {} });

test('queued scan goes to running, then done', async () => {
  const db = fakeDb(queued());
  const seen = [];

  const result = await processScan(job(), deps(db, async () => { seen.push(db.rows.get(SCAN_ID).status); }));

  assert.deepEqual(seen, ['running'], 'status is running while the work happens');
  assert.equal(result.status, 'done');
  assert.deepEqual(db.rows.get(SCAN_ID), { id: SCAN_ID, status: 'done', started_at: 'T1', finished_at: 'T2' });
});

for (const status of ['done', 'partial', 'failed']) {
  test(`a job for an already-${status} scan is skipped and changes nothing`, async () => {
    const finished = { id: SCAN_ID, status, started_at: 'T1', finished_at: 'T2' };
    const db = fakeDb(finished);
    let worked = false;

    const result = await processScan(job(), deps(db, async () => { worked = true; }));

    assert.equal(result.skipped, true);
    assert.equal(worked, false);
    assert.deepEqual(db.rows.get(SCAN_ID), finished);
  });
}

test('a retry of a scan left running keeps the original started_at', async () => {
  const db = fakeDb({ id: SCAN_ID, status: 'running', started_at: 'T0', finished_at: null });

  await processScan(job(1), deps(db));

  assert.equal(db.rows.get(SCAN_ID).status, 'done');
  assert.equal(db.rows.get(SCAN_ID).started_at, 'T0');
});

test('an error on a non-final attempt leaves the scan running and rethrows', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(0, 3), deps(db, async () => { throw new Error('boom'); })), /boom/);

  assert.equal(db.rows.get(SCAN_ID).status, 'running');
});

test('an error on the final attempt marks the scan failed and rethrows', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(2, 3), deps(db, async () => { throw new Error('boom'); })), /boom/);

  assert.equal(db.rows.get(SCAN_ID).status, 'failed');
  assert.equal(db.rows.get(SCAN_ID).finished_at, 'T2');
});

test('an unrecoverable error marks the scan failed even with attempts left', async () => {
  const db = fakeDb(queued());

  await assert.rejects(
    processScan(job(0, 3), deps(db, async () => { throw new UnrecoverableError('bad target'); })),
    UnrecoverableError,
  );

  assert.equal(db.rows.get(SCAN_ID).status, 'failed');
});

test('a job for a missing scan fails without retries', async () => {
  const db = fakeDb();

  await assert.rejects(processScan(job(), deps(db)), UnrecoverableError);
});

test('a job without a scanId fails without retries', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan({ ...job(), data: {} }, deps(db)), UnrecoverableError);
  assert.equal(db.rows.get(SCAN_ID).status, 'queued');
});

// ---- unverified targets (defense in depth) ----

test('a scan of an unverified target is marked failed and never run', async () => {
  const db = fakeDb(queued(), { verified: false });
  let worked = false;

  const result = await processScan(job(), deps(db, async () => { worked = true; }));

  assert.equal(worked, false, 'the scan work must not run');
  assert.deepEqual(result, { scanId: SCAN_ID, status: 'failed', skipped: true, reason: NOT_VERIFIED });
  assert.equal(NOT_VERIFIED, 'target not verified');
  assert.deepEqual(db.rows.get(SCAN_ID), {
    id: SCAN_ID,
    status: 'failed',
    started_at: null, // never went to running
    finished_at: 'T2',
    failure_reason: 'target not verified',
  });
  assert.ok(!db.calls.some((sql) => sql.includes("SET status = 'running'")));
});

test('an unverified target does not throw, so BullMQ will not retry it', async () => {
  const db = fakeDb(queued(), { verified: false });

  await assert.doesNotReject(processScan(job(0, 3), deps(db)));
});

test('a retry of a running scan whose target is unverified is also failed', async () => {
  const db = fakeDb({ id: SCAN_ID, status: 'running', started_at: 'T0', finished_at: null }, { verified: false });

  const result = await processScan(job(1), deps(db));

  assert.equal(result.status, 'failed');
  assert.equal(db.rows.get(SCAN_ID).failure_reason, 'target not verified');
});

test('an already-done scan of an unverified target is left alone', async () => {
  const finished = { id: SCAN_ID, status: 'done', started_at: 'T1', finished_at: 'T2' };
  const db = fakeDb(finished, { verified: false });

  const result = await processScan(job(), deps(db));

  assert.equal(result.status, 'done');
  assert.equal(result.skipped, true);
  assert.deepEqual(db.rows.get(SCAN_ID), finished);
});

test('the target is checked before the scan is marked running', async () => {
  const db = fakeDb(queued());

  await processScan(job(), deps(db));

  const checkAt = db.calls.findIndex((sql) => sql.includes('JOIN targets'));
  const runAt = db.calls.findIndex((sql) => sql.includes("SET status = 'running'"));
  assert.ok(checkAt !== -1 && checkAt < runAt);
});

// ---- failure_reason for errors ----

test('a work failure on the final attempt stores the error message', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(2, 3), deps(db, async () => { throw new Error('nmap exited with code 1'); })));

  assert.equal(db.rows.get(SCAN_ID).status, 'failed');
  assert.equal(db.rows.get(SCAN_ID).failure_reason, 'nmap exited with code 1');
});

test('an unrecoverable error stores its message too', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(0, 3), deps(db, async () => { throw new UnrecoverableError('bad target'); })));

  assert.equal(db.rows.get(SCAN_ID).failure_reason, 'bad target');
});

test('a failure on a non-final attempt stores no reason yet', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(0, 3), deps(db, async () => { throw new Error('boom'); })));

  assert.equal(db.rows.get(SCAN_ID).status, 'running');
  assert.equal(db.rows.get(SCAN_ID).failure_reason, undefined);
});

test('failureReason keeps only the first line, never the stack', () => {
  const err = new Error('connect ECONNREFUSED 10.0.0.5:80\n    at TCPConnectWrap.afterConnect');

  const reason = failureReason(err);

  assert.equal(reason, 'connect ECONNREFUSED 10.0.0.5:80');
  assert.ok(!reason.includes(' at '));
  assert.ok(!failureReason(new Error('boom')).includes('process-scan'), 'stack is not included');
});

test('failureReason caps long messages at 500 characters', () => {
  const reason = failureReason(new Error('x'.repeat(2000)));

  assert.equal(reason.length, 500);
  assert.ok(reason.endsWith('...'));
});

test('failureReason handles non-Error throws and empty messages', () => {
  assert.equal(failureReason('plain string'), 'plain string');
  assert.equal(failureReason(42), '42');
  assert.equal(failureReason(undefined), 'undefined');
  assert.equal(failureReason(new Error('')), 'unknown error');
});

// ---- partial: some results saved, then a later step (Nuclei) failed ----

const nucleiFails = async () => {
  throw new PartialScanError('nuclei: nuclei timed out after 900s and was killed');
};

test('a partial failure on a non-final attempt is retried like any error', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(0, 3), deps(db, nucleiFails)), PartialScanError);

  assert.equal(db.rows.get(SCAN_ID).status, 'running');
  assert.equal(db.rows.get(SCAN_ID).failure_reason, undefined);
});

test('a partial failure on the final attempt marks the scan partial with the reason', async () => {
  const db = fakeDb({ id: SCAN_ID, status: 'running', started_at: 'T0', finished_at: null });

  const result = await processScan(job(2, 3), deps(db, nucleiFails));

  assert.deepEqual(result, {
    scanId: SCAN_ID,
    status: 'partial',
    reason: 'nuclei: nuclei timed out after 900s and was killed',
  });
  assert.deepEqual(db.rows.get(SCAN_ID), {
    id: SCAN_ID,
    status: 'partial',
    started_at: 'T0',
    finished_at: 'T2',
    failure_reason: 'nuclei: nuclei timed out after 900s and was killed',
  });
});

test('a final partial does not throw, so BullMQ completes the job instead of failing it', async () => {
  const db = fakeDb(queued());

  await assert.doesNotReject(processScan(job(0, 1), deps(db, nucleiFails)));
  assert.ok(!db.calls.some((sql) => sql.includes("SET status = 'failed'")));
});

test('a partial reason keeps only the first line and is capped', async () => {
  const db = fakeDb(queued());
  const long = `nuclei: ${'x'.repeat(1000)}\nsecond line`;

  await processScan(job(0, 1), deps(db, async () => { throw new PartialScanError(long); }));

  assert.equal(db.rows.get(SCAN_ID).failure_reason.length, 500);
  assert.ok(!db.rows.get(SCAN_ID).failure_reason.includes('second line'));
});

test('a plain (non-partial) error on the final attempt is still failed, not partial', async () => {
  const db = fakeDb(queued());

  await assert.rejects(processScan(job(2, 3), deps(db, async () => { throw new Error('nmap broke'); })));

  assert.equal(db.rows.get(SCAN_ID).status, 'failed');
});

// ---- shutdown: the worker killed the scanner, the job goes back to the queue ----

// A job that records moveToWait calls.
const requeueableJob = (attemptsMade = 0, attempts = 3) => {
  const j = { ...job(attemptsMade, attempts), moved: [] };
  j.moveToWait = async (token) => { j.moved.push(token); return 0; };
  return j;
};
const killed = async () => { throw new Error('nuclei was stopped (SIGKILL)'); };
const stoppingDeps = (db, work) => ({ db, work, token: 'tok-1', isStopping: () => true, log: () => {} });

test('a scan killed by shutdown is moved back to waiting with the worker token', async () => {
  const db = fakeDb(queued());
  const j = requeueableJob();

  await assert.rejects(processScan(j, stoppingDeps(db, killed)), WaitingError);

  assert.deepEqual(j.moved, ['tok-1']);
});

test('even on the final attempt, a shutdown never marks the scan failed or partial', async () => {
  for (const work of [killed, nucleiFails]) {
    const db = fakeDb(queued());

    await assert.rejects(processScan(requeueableJob(2, 3), stoppingDeps(db, work)), WaitingError);

    const row = db.rows.get(SCAN_ID);
    assert.equal(row.status, 'running', 'left running for the next worker');
    assert.equal(row.failure_reason, undefined);
    assert.equal(row.finished_at, null);
  }
});

test('the requeued job is picked up again after the restart and finishes', async () => {
  const db = fakeDb(queued());
  await assert.rejects(processScan(requeueableJob(), stoppingDeps(db, killed)), WaitingError);

  // New worker, same job (attemptsMade unchanged: moveToWait doesn't count an attempt).
  const result = await processScan(job(0, 3), deps(db));

  assert.equal(result.status, 'done');
  assert.equal(db.rows.get(SCAN_ID).started_at, 'T1', 'keeps the first start time');
});

test('if moving the job back fails, that error is thrown (the stalled check re-queues it later)', async () => {
  const db = fakeDb(queued());
  const j = requeueableJob(2, 3);
  j.moveToWait = async () => { throw new Error('Connection is closed.'); };

  await assert.rejects(processScan(j, stoppingDeps(db, killed)), /Connection is closed/);
  assert.equal(db.rows.get(SCAN_ID).status, 'running');
});

test('a scan that finishes during shutdown is still marked done', async () => {
  const db = fakeDb(queued());

  const result = await processScan(requeueableJob(), stoppingDeps(db, async () => {}));

  assert.equal(result.status, 'done');
});
