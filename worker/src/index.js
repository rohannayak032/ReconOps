import pg from 'pg';
import { Redis } from 'ioredis';
import { Worker } from 'bullmq';
import { SCANS_QUEUE } from './queue.js';
import { processScan } from './process-scan.js';
import { createNmapWork } from './nmap-work.js';
import { syncPendingIssues } from './issues.js';
import { createTargetPolicy } from './target-policy.js';
import { scannerProcesses } from './children.js';
import { createShutdown } from './shutdown.js';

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

// Fold finished scans into the issues table (see issues.js). Never fails a
// job: a scan that didn't sync stays pending and is picked up next time.
async function syncIssues() {
  try {
    await syncPendingIssues(db);
  } catch (err) {
    console.error('issues sync failed, will retry after the next scan or restart:', err.message);
  }
}

// Set below; the processor only runs after the worker exists.
let isStopping = () => false;

const worker = new Worker(
  SCANS_QUEUE,
  async (job, token) => {
    const result = await processScan(job, { db, work, token, isStopping });
    if (result.status === 'done' || result.status === 'partial') await syncIssues();
    return result;
  },
  { connection, concurrency: 1 },
);

// At startup: anything that finished but wasn't synced yet. The first start
// after the issues migration is the backfill of every existing scan.
syncIssues();

worker.on('ready', () => console.log(`worker listening on queue "${SCANS_QUEUE}"`));
worker.on('failed', (job, err) => {
  console.error(`job ${job?.id} failed (attempt ${job?.attemptsMade}):`, err.message);
});
worker.on('error', (err) => console.error('worker error:', err.message));

// On SIGTERM: stop taking jobs, kill any running nmap/nuclei, and put the
// interrupted job back in the queue for after the restart (see shutdown.js).
const stopper = createShutdown({ worker, children: scannerProcesses, db, connection });
isStopping = stopper.isStopping;
process.on('SIGTERM', () => stopper.shutdown('SIGTERM'));
process.on('SIGINT', () => stopper.shutdown('SIGINT'));
