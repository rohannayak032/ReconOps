import express from 'express';
import { SCAN_JOB_OPTIONS } from './queue.js';

const CHECK_TIMEOUT_MS = 2000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PG_FOREIGN_KEY_VIOLATION = '23503';

// Reject if `promise` doesn't settle within `ms`, so a hung dependency
// produces a 503 instead of a hanging request.
function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * @param {object} deps
 * @param {{ query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> }} deps.db  e.g. a pg.Pool
 * @param {{ ping: () => Promise<unknown> }} deps.redis  e.g. an ioredis client
 * @param {{ add: (name: string, data: object, opts?: object) => Promise<unknown> }} deps.scansQueue  e.g. a BullMQ Queue
 */
export function createApp({ db, redis, scansQueue }) {
  const app = express();
  app.use(express.json());

  app.post('/scans', async (req, res, next) => {
    try {
      const targetId = req.body?.targetId;
      if (typeof targetId !== 'string' || !UUID_RE.test(targetId)) {
        return res.status(400).json({ error: 'targetId must be a UUID string' });
      }

      const target = await db.query('SELECT 1 FROM targets WHERE id = $1', [targetId]);
      if (target.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }

      let scan;
      try {
        const inserted = await db.query(
          'INSERT INTO scans (target_id) VALUES ($1) RETURNING *',
          [targetId],
        );
        scan = inserted.rows[0];
      } catch (err) {
        // Target deleted between the check and the insert.
        if (err.code === PG_FOREIGN_KEY_VIOLATION) {
          return res.status(404).json({ error: 'target not found' });
        }
        throw err;
      }

      try {
        // jobId = scan id: BullMQ ignores a second add with the same id.
        await scansQueue.add('scan', { scanId: scan.id }, { ...SCAN_JOB_OPTIONS, jobId: scan.id });
      } catch (err) {
        // No job means nothing would ever move this row out of 'queued'.
        console.error('failed to enqueue scan job:', err.message);
        await db.query('DELETE FROM scans WHERE id = $1', [scan.id]).catch((delErr) => {
          console.error(`failed to delete orphaned scan ${scan.id}:`, delErr.message);
        });
        return res.status(503).json({ error: 'could not queue scan, try again' });
      }

      return res.status(202).json(scan);
    } catch (err) {
      return next(err);
    }
  });

  app.get('/health', async (_req, res) => {
    const checks = {
      postgres: () => db.query('SELECT 1'),
      redis: () => redis.ping(),
    };

    const names = Object.keys(checks);
    const results = await Promise.allSettled(
      names.map((name) => withTimeout(checks[name](), CHECK_TIMEOUT_MS)),
    );

    const report = {};
    results.forEach((result, i) => {
      const name = names[i];
      if (result.status === 'fulfilled') {
        report[name] = 'ok';
      } else {
        report[name] = 'error';
        console.error(`health check failed: ${name}:`, result.reason?.message ?? result.reason);
      }
    });

    const healthy = Object.values(report).every((s) => s === 'ok');
    res.status(healthy ? 200 : 503).json({
      status: healthy ? 'ok' : 'error',
      checks: report,
    });
  });

  // Malformed JSON bodies and any unexpected errors.
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'invalid JSON body' });
    }
    // Other body-parser client errors (e.g. 413 too large, 415 bad charset).
    if (err.expose && err.status >= 400 && err.status < 500) {
      return res.status(err.status).json({ error: err.message });
    }
    console.error('unhandled error:', err);
    return res.status(500).json({ error: 'internal error' });
  });

  return app;
}
