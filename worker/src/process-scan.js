import { UnrecoverableError, WaitingError } from 'bullmq';

export const PLACEHOLDER_WORK_MS = 3000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Every status change is guarded by the status it expects to move from, so a
// retried, stalled or duplicated job can't drag a finished scan backwards.
// started_at keeps its first value across retries (COALESCE).
const MARK_RUNNING = `
  UPDATE scans
     SET status = 'running', started_at = COALESCE(started_at, now())
   WHERE id = $1 AND status IN ('queued', 'running')
  RETURNING *`;

const MARK_DONE = `
  UPDATE scans
     SET status = 'done', finished_at = now()
   WHERE id = $1 AND status = 'running'
  RETURNING *`;

// $2 is the failure_reason, or null when there's no specific reason to record.
const MARK_FAILED = `
  UPDATE scans
     SET status = 'failed', finished_at = now(), failure_reason = $2
   WHERE id = $1 AND status IN ('queued', 'running')
  RETURNING *`;

// Some results were saved before a later step failed (e.g. ports saved, then
// Nuclei failed). $2 says what failed.
const MARK_PARTIAL = `
  UPDATE scans
     SET status = 'partial', finished_at = now(), failure_reason = $2
   WHERE id = $1 AND status = 'running'
  RETURNING *`;

const LOAD_SCAN = 'SELECT * FROM scans WHERE id = $1';

// The scan's status plus whether its target is verified, read fresh for every job.
const LOAD_SCAN_TARGET = `
  SELECT s.status, t.verified_at
    FROM scans s
    JOIN targets t ON t.id = s.target_id
   WHERE s.id = $1`;

export const NOT_VERIFIED = 'target not verified';

/**
 * Thrown by `work` when it already saved part of the result before a later step
 * failed. Retried like any error. On the final attempt the scan becomes
 * 'partial' (not 'failed'), with this error's message as the failure_reason.
 */
export class PartialScanError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = 'PartialScanError';
  }
}

const MAX_REASON_LENGTH = 500;

// A short, safe failure reason for the scans table: just the first line of the
// error message, capped in length. Never the stack trace.
export function failureReason(err) {
  const message = err instanceof Error ? err.message : String(err);
  const firstLine = message.split('\n')[0].trim() || 'unknown error';
  return firstLine.length > MAX_REASON_LENGTH
    ? `${firstLine.slice(0, MAX_REASON_LENGTH - 3)}...`
    : firstLine;
}

function isFinalAttempt(job, err) {
  if (err instanceof UnrecoverableError) return true;
  // attemptsMade counts previous failed attempts; BullMQ retries only while
  // attemptsMade + 1 < attempts.
  return job.attemptsMade + 1 >= (job.opts?.attempts ?? 1);
}

/**
 * Process one scan job.
 *
 * @param {import('bullmq').Job} job      data must be { scanId }
 * @param {object} deps
 * @param {{ query: Function }} deps.db   e.g. a pg.Pool
 * @param {(scan: object) => Promise<void>} [deps.work]  the scan itself (index.js passes the Nmap scan; default: a 3s placeholder)
 * @param {string} [deps.token]  the worker's lock token for this job (BullMQ's 2nd processor argument)
 * @param {() => boolean} [deps.isStopping]  true once the worker is shutting down
 * @param {(msg: string) => void} [deps.log]
 * @returns {Promise<{ scanId: string, status: string, skipped?: boolean, reason?: string }>}
 *   status is 'done', or 'partial' when work threw a PartialScanError on the final attempt.
 */
export async function processScan(
  job,
  { db, work = () => sleep(PLACEHOLDER_WORK_MS), token, isStopping = () => false, log = console.log },
) {
  const scanId = job.data?.scanId;
  if (typeof scanId !== 'string') {
    throw new UnrecoverableError(`job ${job.id} has no scanId`);
  }

  // Defense in depth: the API already refuses scans of unverified targets, but
  // re-check here in case a job got queued some other way (or before a bug fix).
  const scanTarget = await db.query(LOAD_SCAN_TARGET, [scanId]);
  if (scanTarget.rows.length === 0) {
    // Scan (or its target) was deleted; retrying won't bring it back.
    throw new UnrecoverableError(`scan ${scanId} not found`);
  }
  if (scanTarget.rows[0].verified_at == null) {
    // Guarded like every status change: a scan that already finished stays as it is.
    const failed = await db.query(MARK_FAILED, [scanId, NOT_VERIFIED]);
    const status = failed.rows[0]?.status ?? scanTarget.rows[0].status;
    log(`scan ${scanId} not run: ${NOT_VERIFIED} (job ${job.id})`);
    // Returning (not throwing) completes the job, so BullMQ won't retry it.
    return { scanId, status, skipped: true, reason: NOT_VERIFIED };
  }

  const started = await db.query(MARK_RUNNING, [scanId]);
  if (started.rows.length === 0) {
    const { rows } = await db.query(LOAD_SCAN, [scanId]);
    if (rows.length === 0) {
      // Scan (or its target) was deleted; retrying won't bring it back.
      throw new UnrecoverableError(`scan ${scanId} not found`);
    }
    log(`scan ${scanId} already ${rows[0].status}, skipping job ${job.id}`);
    return { scanId, status: rows[0].status, skipped: true };
  }

  log(`scan ${scanId} running (job ${job.id}, attempt ${job.attemptsMade + 1})`);

  try {
    await work(started.rows[0]);
  } catch (err) {
    if (isStopping()) {
      // The worker is shutting down and killed the scanner, so this isn't a real
      // failure. Put the job back in the queue without using up an attempt; the
      // scan stays 'running' and the next worker reruns it (saves are idempotent).
      // If this fails (e.g. Redis is gone), the job stays active and BullMQ's
      // stalled check re-queues it after the restart instead.
      await job.moveToWait(token);
      log(`scan ${scanId} interrupted by shutdown, job ${job.id} moved back to waiting`);
      throw new WaitingError();
    }
    if (err instanceof PartialScanError && isFinalAttempt(job, err)) {
      // Keep what was saved. Return (don't throw): the scan has its final
      // status, so the job is complete and BullMQ won't retry it.
      const partial = await db.query(MARK_PARTIAL, [scanId, failureReason(err)]);
      const status = partial.rows[0]?.status ?? (await db.query(LOAD_SCAN, [scanId])).rows[0]?.status;
      log(`scan ${scanId} ${status}: ${err.message}`);
      return { scanId, status, reason: failureReason(err) };
    }
    if (isFinalAttempt(job, err)) {
      await db.query(MARK_FAILED, [scanId, failureReason(err)]);
      log(`scan ${scanId} failed: ${err.message}`);
    } else {
      // Leave it 'running'; the retry is allowed to pick it up again.
      log(`scan ${scanId} attempt ${job.attemptsMade + 1} failed, will retry: ${err.message}`);
    }
    throw err;
  }

  const done = await db.query(MARK_DONE, [scanId]);
  const status = done.rows[0]?.status ?? (await db.query(LOAD_SCAN, [scanId])).rows[0]?.status;
  log(`scan ${scanId} ${status}`);
  return { scanId, status };
}
