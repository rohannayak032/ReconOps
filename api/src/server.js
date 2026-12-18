import pg from 'pg';
import { Redis } from 'ioredis';
import { Queue } from 'bullmq';
import { createApp } from './app.js';
import { checkOwnership } from './verify.js';
import { createTargetPolicy } from './target-policy.js';
import { SCANS_QUEUE } from './queue.js';

const { DATABASE_URL, REDIS_URL } = process.env;
const PORT = Number(process.env.PORT ?? 3000);

const missing = Object.entries({ DATABASE_URL, REDIS_URL })
  .filter(([, value]) => !value)
  .map(([name]) => name);
if (missing.length > 0) {
  console.error(`Missing required env vars: ${missing.join(', ')}`);
  process.exit(1);
}

const db = new pg.Pool({
  connectionString: DATABASE_URL,
  connectionTimeoutMillis: 2000,
});
// An idle client erroring (e.g. Postgres restarted) must not crash the process.
db.on('error', (err) => console.error('postgres pool error:', err.message));

const redisOptions = {
  // Fail commands fast while disconnected instead of queueing them;
  // ioredis keeps reconnecting in the background.
  maxRetriesPerRequest: 1,
  enableOfflineQueue: false,
  connectTimeout: 2000,
};
const redis = new Redis(REDIS_URL, redisOptions);
redis.on('error', (err) => console.error('redis error:', err.message));

// The queue gets its own connection. It only adds jobs (no blocking reads),
// so the fail-fast options are fine here: an outage gives POST /scans a 503.
const queueRedis = new Redis(REDIS_URL, redisOptions);
queueRedis.on('error', (err) => console.error('queue redis error:', err.message));
const scansQueue = new Queue(SCANS_QUEUE, { connection: queueRedis });
scansQueue.on('error', (err) => console.error('scans queue error:', err.message));

// Private/reserved addresses are refused unless listed here (e.g. a local lab).
const targetPolicy = createTargetPolicy(process.env.ALLOWED_PRIVATE_TARGETS ?? '');

const app = createApp({
  db,
  redis,
  scansQueue,
  targetPolicy,
  checkOwnership: (target, method) => checkOwnership(target, method, { policy: targetPolicy }),
});
const server = app.listen(PORT, () => {
  console.log(`api listening on port ${PORT}`);
});

function shutdown(signal) {
  console.log(`${signal} received, shutting down`);
  server.close(async () => {
    // BullMQ doesn't close a connection it was handed, so quit it after the queue.
    await scansQueue.close().catch(() => {});
    await Promise.allSettled([db.end(), redis.quit(), queueRedis.quit()]);
    process.exit(0);
  });
  // Don't hang forever on open keep-alive connections.
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
