// Exit no matter what after this long. Keep it under compose's stop_grace_period
// (30s), so Docker never has to SIGKILL us mid-cleanup.
export const SHUTDOWN_TIMEOUT_MS = 25_000;

/**
 * Graceful shutdown for the worker, without waiting for a long scan to finish:
 *
 * 1. Stop taking new jobs (worker.close() also waits for the active job).
 * 2. Kill the running nmap/nuclei processes, so the active job ends now. It
 *    sees isStopping() and puts itself back in the queue (see processScan).
 * 3. Close Postgres and Redis, then exit.
 *
 * @returns {{ shutdown: (signal: string) => Promise<void>, isStopping: () => boolean }}
 */
export function createShutdown({
  worker,
  children,
  db,
  connection,
  exit = (code) => process.exit(code),
  log = console.log,
  timeoutMs = SHUTDOWN_TIMEOUT_MS,
}) {
  let stopping = false;

  async function shutdown(signal) {
    if (stopping) return;
    stopping = true;
    log(`${signal} received: no new jobs, stopping any running scan`);

    // If something hangs, exit anyway.
    const timer = setTimeout(() => {
      log('shutdown timed out, exiting');
      exit(1);
    }, timeoutMs);
    timer.unref?.();

    try {
      // close() first, so no new job starts after the kill below.
      const closed = worker.close();
      const killed = children.killAll();
      if (killed > 0) log(`killed ${killed} scanner process(es); their jobs will be retried after restart`);
      await closed;
      // BullMQ doesn't close a connection it was handed.
      await Promise.allSettled([db.end(), connection.quit()]);
      log('worker shut down cleanly');
      clearTimeout(timer);
      exit(0);
    } catch (err) {
      log(`shutdown failed: ${err.message}`);
      clearTimeout(timer);
      exit(1);
    }
  }

  return { shutdown, isStopping: () => stopping };
}
