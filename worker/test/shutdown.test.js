import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createChildTracker } from '../src/children.js';
import { createShutdown } from '../src/shutdown.js';
import { runNmap } from '../src/nmap.js';
import { runNuclei } from '../src/nuclei.js';

// node standing in for a long-running nmap/nuclei: sleeps for a minute.
const hungScanner = (_file, _args, options, callback) =>
  execFile(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], options, callback);

const tick = () => new Promise((resolve) => setImmediate(resolve));

// ---- the child tracker, with real processes ----

for (const [name, run] of [['nmap', runNmap], ['nuclei', runNuclei]]) {
  test(`killAll stops a running ${name} at once, long before its own timeout`, async () => {
    const children = createChildTracker();
    const started = Date.now();
    const scan = run([], { execFile: hungScanner, children });
    await tick();
    assert.equal(children.size, 1, 'the child is tracked while it runs');

    assert.equal(children.killAll(), 1);

    await assert.rejects(scan, { message: `${name} was stopped (SIGKILL)` });
    assert.ok(Date.now() - started < 5000, 'did not wait for the scan');
    assert.equal(children.size, 0, 'forgotten once it exits');
  });
}

test('a child that exits normally is forgotten', async () => {
  const children = createChildTracker();
  const quick = (_f, _a, options, cb) => execFile(process.execPath, ['-e', ''], options, cb);

  await runNmap([], { execFile: quick, children });

  assert.equal(children.size, 0);
  assert.equal(children.killAll(), 0);
});

test('after killAll, a newly started scanner is killed straight away (no nuclei after nmap)', async () => {
  const children = createChildTracker();
  children.killAll();

  await assert.rejects(runNuclei([], { execFile: hungScanner, children }), /nuclei was stopped/);
  assert.equal(children.size, 0);
});

test('killAll ignores a child that is already gone', () => {
  const children = createChildTracker();
  children.track({ kill: () => { throw new Error('ESRCH'); }, once() {} });

  assert.equal(children.killAll(), 0);
});

// ---- createShutdown ----

function fakes({ closeHangs = false } = {}) {
  const events = [];
  let finishClose;
  return {
    events,
    finishClose: () => finishClose(),
    worker: {
      close() {
        events.push('worker.close');
        return new Promise((resolve) => {
          finishClose = resolve;
          if (!closeHangs) setImmediate(resolve);
        });
      },
    },
    children: { killAll: () => { events.push('killAll'); return 1; } },
    db: { end: async () => { events.push('db.end'); } },
    connection: { quit: async () => { events.push('redis.quit'); } },
    exit: (code) => events.push(`exit(${code})`),
  };
}

test('shutdown stops new jobs, kills scanners, then closes connections and exits 0', async () => {
  const f = fakes();
  const { shutdown, isStopping } = createShutdown({ ...f, log: () => {} });
  assert.equal(isStopping(), false);

  const done = shutdown('SIGTERM');
  assert.equal(isStopping(), true, 'stopping is set before anything else happens');
  await done;

  assert.deepEqual(f.events, ['worker.close', 'killAll', 'db.end', 'redis.quit', 'exit(0)']);
});

test('the scanners are killed right away, without waiting for the active job', async () => {
  const f = fakes({ closeHangs: true });
  const { shutdown } = createShutdown({ ...f, log: () => {} });

  const done = shutdown('SIGTERM');
  await tick();
  assert.deepEqual(f.events, ['worker.close', 'killAll'], 'killed while close() is still waiting');

  f.finishClose();
  await done;
  assert.equal(f.events.at(-1), 'exit(0)');
});

test('a second signal does nothing', async () => {
  const f = fakes();
  const { shutdown } = createShutdown({ ...f, log: () => {} });

  await Promise.all([shutdown('SIGTERM'), shutdown('SIGINT')]);

  assert.equal(f.events.filter((e) => e === 'worker.close').length, 1);
  assert.equal(f.events.filter((e) => e.startsWith('exit')).length, 1);
});

test('if closing hangs, it exits with 1 after the timeout', async () => {
  const f = fakes({ closeHangs: true });
  const { shutdown } = createShutdown({ ...f, log: () => {}, timeoutMs: 20 });

  shutdown('SIGTERM');
  await new Promise((resolve) => setTimeout(resolve, 60));

  assert.ok(f.events.includes('exit(1)'));
  assert.ok(!f.events.includes('exit(0)'));
});

test('if closing the worker throws, it exits with 1', async () => {
  const f = fakes();
  f.worker.close = async () => { throw new Error('redis gone'); };

  await createShutdown({ ...f, log: () => {} }).shutdown('SIGTERM');

  assert.equal(f.events.at(-1), 'exit(1)');
});
