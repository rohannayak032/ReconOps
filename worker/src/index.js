import pg from 'pg';
import { Redis } from 'ioredis';
import { Worker } from 'bullmq';
import { SCANS_QUEUE } from './queue.js';
import { processScan } from './process-scan.js';
import { createNmapWork } from './nmap-work.js';
import { createTargetPolicy } from './target-policy.js';

const { DATABASE_URL, REDIS_URL } = process.env;

const missing = Object.entries({ DATABASE_URL, REDIS_URL })
  .filter(([, value]) => !value)
  .map(([name]) => name);
if (missing.length > 0) {
  console.error(`Missing required env vars: ${missing.join(', ')}`);
  process.exit(1);
}

const db = new pg.Pool({
  connectionString: DATABASE_URL,
  connectionTimeoutMillis: 5000,
});
db.on('error', (err) => console.error('postgres pool error:', err.message));

// BullMQ workers block on Redis waiting for jobs, so commands must never give
// up while disconnected: maxRetriesPerRequest must be null.
const connection = new Redis(REDIS_URL, { maxRetriesPerRequest: null });
connection.on('error', (err) => console.error('redis error:', err.message));

// Same rule as the api: private/reserved addresses are only scanned if listed here.
const policy = createTargetPolicy(process.env.ALLOWED_PRIVATE_TARGETS ?? '');
const work = createNmapWork({ db, policy });

const worker = new Worker(
  SCANS_QUEUE,
  (job) => processScan(job, { db, work }),
  { connection, concurrency: 1 },
);

worker.on('ready', () => console.log(`worker listening on queue "${SCANS_QUEUE}"`));
worker.on('failed', (job, err) => {
  console.error(`job ${job?.id} failed (attempt ${job?.attemptsMade}):`, err.message);
});
worker.on('error', (err) => console.error('worker error:', err.message));

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal} received, waiting for the active job to finish`);

  // If something hangs, exit anyway. Keep this under compose's stop_grace_period.
  setTimeout(() => {
    console.error('shutdown timed out, exiting');
    process.exit(1);
  }, 25_000).unref();

  // Stops fetching new jobs and resolves once the in-flight job has finished.
  await worker.close();
  // BullMQ doesn't close a connection it was handed.
  await Promise.allSettled([db.end(), connection.quit()]);
  console.log('worker shut down cleanly');
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
