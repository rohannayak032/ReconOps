// Queue name and job options for scan jobs.
// Keep in sync with worker/src/queue.js: the worker must listen on the same name.
export const SCANS_QUEUE = 'scans';

export const SCAN_JOB_OPTIONS = {
  attempts: 3,
  backoff: { type: 'exponential', delay: 1000 },
  // Keep finished jobs for a while so a duplicate add with the same jobId is
  // ignored, and failures can be inspected; then let Redis reclaim the space.
  removeOnComplete: { age: 24 * 3600 },
  removeOnFail: { age: 7 * 24 * 3600 },
};
