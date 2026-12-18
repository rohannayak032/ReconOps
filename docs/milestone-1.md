ReconOps is a web platform for scanning targets you own for vulnerabilities. Scans go into a Redis/BullMQ queue and are processed by a separate worker, so long-running scans never block the API.

Milestone 1 built the foundation: five Docker services (web, api, worker, Postgres, Redis), database migrations, and a working scan pipeline with placeholder scans. A status page checks Postgres and Redis every 5 seconds and shows OK, Degraded, or Unreachable. CI runs the tests and a Docker build on every push.

Security choices: ports are bound to 127.0.0.1 only, nginx runs as a non-root user and sends security headers, and the worker's status updates are idempotent, so a retried job can't corrupt a scan.

Key design problem: BullMQ can run the same job more than once, for example if the worker crashes mid-scan and the job is retried. A naive worker could then overwrite a finished scan or mark it "running" again. I made the status updates guarded: each UPDATE only applies if the scan is in the expected previous state (e.g. queued → running only if it's still queued), so a duplicate run changes nothing. The worker also shuts down gracefully, so jobs aren't left half-done.

Next (Milestone 2): prove target ownership with a DNS or HTTP token, block scans of unverified targets, then add real Nmap and Nuclei scans.