/**
 * Keeps track of the scanner processes (nmap, nuclei) that are running, so a
 * shutdown can kill them instead of waiting up to ~20 minutes for a scan.
 */
export function createChildTracker() {
  const running = new Set();
  const killedByUs = new WeakSet();
  let stopped = false;
  const kill = (child) => {
    killedByUs.add(child);
    try {
      return child.kill('SIGKILL');
    } catch {
      return false; // already gone
    }
  };
  return {
    /**
     * Remember a child until it exits. Returns the child, for chaining.
     * After killAll(), a new child is killed straight away: a scan that was
     * between Nmap and Nuclei at shutdown must not start Nuclei.
     */
    track(child) {
      if (!child || typeof child.kill !== 'function') return child;
      if (stopped) {
        kill(child);
        return child;
      }
      running.add(child);
      const forget = () => running.delete(child);
      child.once?.('exit', forget);
      child.once?.('error', forget);
      return child;
    },
    /** SIGKILL every tracked child, and any tracked later. Returns how many were signalled. */
    killAll() {
      stopped = true;
      let killed = 0;
      for (const child of running) {
        if (kill(child)) killed += 1;
      }
      return killed;
    },
    /**
     * True if killAll() killed this child. Node reports any kill() as
     * err.killed, so this is how a run tells "stopped" apart from "timed out".
     */
    wasStopped(child) {
      return child != null && killedByUs.has(child);
    },
    get size() {
      return running.size;
    },
  };
}

// The one tracker the worker uses. runNmap and runNuclei register with it by
// default; tests pass their own.
export const scannerProcesses = createChildTracker();
