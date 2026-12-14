import express from 'express';

const CHECK_TIMEOUT_MS = 2000;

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
 * @param {{ query: (sql: string) => Promise<unknown> }} deps.db     e.g. a pg.Pool
 * @param {{ ping: () => Promise<unknown> }}             deps.redis  e.g. an ioredis client
 */
export function createApp({ db, redis }) {
  const app = express();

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

  return app;
}
