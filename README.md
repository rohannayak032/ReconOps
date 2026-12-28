# ReconOps

**What it does**

- Scans domains and IPs **you prove you own** (DNS TXT record or an HTTP token file) with Nmap and Nuclei, in a background worker.
- Turns every scan's findings into deduplicated **issues** per target, marked open or fixed as later scans come in.
- Shows it all in a small React web UI: dashboard, targets, live scan progress and results.

![Dashboard: target and scan counts, open issues by severity, recent scans](docs/screenshots/dashboard.png)

ReconOps is a self-hosted, local-only portfolio project (see
[Known limitations](#known-limitations)). It runs with Docker Compose: an
Express API, a BullMQ worker, Postgres, Redis, and an nginx-served React app,
plus an isolated OWASP Juice Shop lab to practise on. Milestones 1 to 4 are
done (see [Roadmap](#roadmap)).

> [!WARNING]
> **Authorized use only.** Only scan systems you own or have explicit
> written permission to test. Scanning third-party systems without
> authorization may be illegal where you live and is against the purpose of
> this project. ReconOps enforces this: a target must pass an ownership
> verification check before it can be scanned, and scans against unverified
> targets are rejected. See [Safety controls](#safety-controls).

## Architecture

```mermaid
flowchart LR
    browser([Browser]) -->|":8080"| nginx["web<br/>nginx + React build"]
    nginx -->|"/api/* proxied"| api["api<br/>Express"]
    api -->|"enqueue scan job"| redis[("Redis<br/>BullMQ queue")]
    redis -->|"consume job"| worker["worker<br/>BullMQ worker"]
    worker -->|"update scan status"| pg[("Postgres")]
    api -->|"targets / scans"| pg
    migrate["migrate<br/>node-pg-migrate"] -. "runs once at startup" .-> pg
    subgraph labnet ["lab network (internal, profile: lab)"]
        lab["lab<br/>nginx: token + proxy"] --> juice["juice-shop<br/>OWASP Juice Shop"]
    end
    api -. "ownership check" .-> lab
    worker -. "scans" .-> lab
```

| Service    | What it does |
|------------|--------------|
| `web`      | nginx (unprivileged) serving the built React app (dashboard, targets, scans, status), with security headers (CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`). It proxies `/api/*` to the api. |
| `api`      | Express, see [API](#api). `GET /health` checks Postgres and Redis (2 s timeout each, 503 if either is down). `POST /scans` checks the target is verified, inserts a `queued` scan, and enqueues a job whose id is the scan id, so duplicates are ignored. |
| `redis`    | Backs the BullMQ `scans` queue. |
| `worker`   | Consumes scan jobs. Runs Nmap on the target's checked IP, then Nuclei (pinned binary and templates, no runtime updates) on the open HTTP(S) ports of that same IP, with the hostname only as the Host header and TLS SNI. Every status change is guarded by the status it expects to move from (`queued → running → done/partial/failed`), so retried or duplicate jobs can't move a finished scan backwards. `partial` means the Nmap ports were saved but Nuclei failed on the final attempt (see `failure_reason`). After each finished scan it folds the findings into issues (see [Issues](#issues-deduplication)). |
| `postgres` | `targets`, `scans`, `scan_ports`, `scan_findings` and `issues` tables. |
| `migrate`  | Runs pending SQL migrations, then exits. The api and worker wait for it to complete successfully. |
| `lab`      | Only with `--profile lab`. nginx (unprivileged) that serves the ownership token and proxies everything else to Juice Shop. Reached as `lab.reconops.test`. |
| `juice-shop` | Only with `--profile lab`. [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately vulnerable app to scan. |

### API

| Endpoint | What it does |
|----------|--------------|
| `GET /dashboard` | Counts of targets (total, verified), scans by status, open issues by severity, fixed issues, and the 5 newest scans. |
| `GET /targets` | All targets, newest first, each with `verified`. |
| `POST /targets` | Add a domain or IP. 400 if invalid or private, 409 if it already exists. Returns the ownership token and instructions. |
| `GET /targets/:id` | One target, with its verification instructions. |
| `POST /targets/:id/verify` | Check ownership with `{"method": "dns"}` or `"http"`. 422 `{"verified": false}` if the record or file isn't there yet. |
| `GET /targets/:id/scans` | That target's scans, newest first. |
| `GET /targets/:id/issues` | That target's deduplicated issues: open first, then by severity. Each has its status, `fixed_at`, and first/last seen scan and time. |
| `POST /scans` | Start a scan of a verified target (`{"targetId": ...}`). 403 if not verified. |
| `GET /scans/:id` | A scan's status, timings, `failure_reason`, ports and findings (most severe first). |
| `GET /health` | Postgres and Redis status. |

Lists return at most 200 rows. Through the web UI the same endpoints live under `/api`.

Only `web` (8080) and `api` (3000) are published, and only on `127.0.0.1`.
The lab services publish nothing: they sit on an internal `lab` network with
no internet access, which only the api and worker also join.

### Issues (deduplication)

A scan's findings are raw: the same problem shows up again on every scan. The
worker folds them into **issues**, one per problem per target, identified by a
fingerprint: sha256 of the template id, the matcher name and the normalized
place it matched. Normalizing lower-cases the host, drops default ports
(`:80`, `:443`) and the trailing slash. For a domain target, an IP in the URL
counts as the domain itself (the worker only ever points Nuclei at that
domain's one checked IP), so older findings stored with the IP and newer ones
stored with the hostname are the same issue.

After each finished scan, in one transaction:

- every finding becomes or updates its issue, and a fixed issue that shows up
  again is reopened;
- only a `done` scan marks open issues it didn't find as **fixed**. A
  `partial` scan (Nuclei failed) may have missed things, so it never does;
- an older scan that finishes after a newer one can't fix or rewind what the
  newer one saw.

Scans that existed before the `issues` table are backfilled, oldest first,
the next time the worker starts. A sync that fails is retried then too.

## Safety controls

- **Ownership verification.** A target can only be scanned after you prove you
  control it, with a DNS TXT record or a token file served over HTTP. The api
  refuses scans of unverified targets, and the worker checks again before
  every job.
- **SSRF block.** Private, loopback, link-local and other reserved addresses
  are refused for ownership checks and scans, unless explicitly listed in
  `ALLOWED_PRIVATE_TARGETS`. The address is checked at connect time (no DNS
  rebinding), every address a domain resolves to must pass, and the scanners
  are given that one checked IP: Nmap with `-n`, Nuclei with the IP as its
  target and the hostname only as the Host header and TLS SNI. HTTP checks and
  Nuclei don't follow redirects.
- **Isolated lab.** The practice target runs on an internal Docker network
  with no internet access and nothing published to the host.
- **No shell.** Nmap and Nuclei run via `execFile` with an argument array, so
  nothing in a target can be read as a command or an option.
- **Non-root.** Every container runs as a non-root user, including the
  scanners (Nmap uses TCP connect scans, which need no raw sockets).
- **Pinned and checksummed tools.** Nmap is an exact Alpine package version.
  Nuclei and its templates are pinned releases whose SHA-256 is checked at
  build time. Nothing updates at runtime (`-disable-update-check`).
- **Rate limits and timeouts.** Nuclei: 50 requests/s, 10 s per request,
  1 retry, only signed HTTP templates, `dos`/`intrusive`/`fuzz` templates
  excluded, and no out-of-band callbacks (`-no-interactsh`). Nmap and Nuclei
  each have a hard timeout (6 and 15 minutes) after which they are killed.
- **Clean shutdown.** On `SIGTERM` the worker stops taking jobs, kills any
  running scanner, and puts the job back in the queue to rerun after restart.
- **Only on localhost.** Only `web` and `api` publish ports, and only on
  `127.0.0.1`.

## Project layout

```
api/      Express API, SQL migrations (db/migrations), tests
worker/   BullMQ scan worker, tests
web/      React + Vite UI (dashboard, targets, scans, status), nginx config, tests
lab/      Local lab: nginx config and the ownership token file
docs/     Screenshots
.github/  CI workflow
```

## Running locally

Prerequisites: Docker with Compose v2. For running tests outside Docker,
you also need Node.js 22+.

```sh
cp .env.example .env      # then change POSTGRES_PASSWORD (and DATABASE_URL to match)
docker compose up --build
```

- Web UI: <http://127.0.0.1:8080> (status page at `/status`)
- API health: <http://127.0.0.1:3000/health>

Stop with `Ctrl+C` or `docker compose down`. To also delete the database
volume, run `docker compose down -v`.

To work on the frontend with hot reload, keep the compose stack running and,
in `web/`, run `npm install && npm run dev`. Vite proxies `/api` to
`http://127.0.0.1:3000` (override with `API_PROXY_TARGET`).

## Run your first scan

**From the web UI.** Do steps 1 and 2 below, then open
<http://127.0.0.1:8080/targets> and add `lab.reconops.test` as a domain. On
its page, copy the *File contents* value into `lab\verify-token.txt` (it's
served right away), press **Verify** with HTTP, then **Start scan**. The scan
page updates every 3 seconds until it's done, about 5 minutes.

**From PowerShell.** The same flow against the API. It takes about 5 minutes,
most of it Nuclei.

```powershell
# 1. Config: copy the examples, then edit .env: change POSTGRES_PASSWORD
#    (and DATABASE_URL to match) and set ALLOWED_PRIVATE_TARGETS=lab.reconops.test
Copy-Item .env.example .env
Copy-Item lab\verify-token.example.txt lab\verify-token.txt

# 2. Start everything, including the lab
docker compose --profile lab up -d --build

# 3. Add the target. The response holds its ownership token.
$api = 'http://127.0.0.1:3000'
$target = Invoke-RestMethod -Method Post "$api/targets" -ContentType 'application/json' `
  -Body '{"value": "lab.reconops.test", "type": "domain"}'

# 4. Serve the token from the lab, then verify ownership over HTTP
Set-Content -Path lab\verify-token.txt -Value $target.verification.token -NoNewline -Encoding ascii
Invoke-RestMethod -Method Post "$api/targets/$($target.id)/verify" -ContentType 'application/json' `
  -Body '{"method": "http"}'

# 5. Start a scan and wait for it to finish
$scan = Invoke-RestMethod -Method Post "$api/scans" -ContentType 'application/json' `
  -Body (@{ targetId = $target.id } | ConvertTo-Json)
do {
  Start-Sleep -Seconds 15
  $result = Invoke-RestMethod "$api/scans/$($scan.id)"
  Write-Host $result.status
} while ($result.status -in 'queued', 'running')

# 6. Look at the results (findings come most severe first)
$result.ports | Format-Table port, protocol, state, service, product
$result.findings | Group-Object severity -NoElement
$result.findings | Format-Table severity, template_id, matcher_name, matched_at
```

Step 4 should print `verified: True`. The scan ends as `done`, or as
`partial` if Nmap finished but Nuclei failed (`failure_reason` says why). If
step 3 returns `409 target already exists`, the target is already there:
find its id with `docker compose exec postgres psql -U reconops -c "select id, value, verified_at from targets"`
and skip to step 5 if it's already verified.

## Local lab (OWASP Juice Shop)

A safe target you own, for trying the whole flow. It runs only on your
machine, on a Docker network with no internet access, and nothing is
published to the host. The lab is only reachable from the api and worker, at
`http://lab.reconops.test` (a `.test` name, reserved for testing, because a
target needs a domain with a dot in it).

These are the same steps as [Run your first scan](#run-your-first-scan), with
`sh` and `curl` for macOS and Linux.

1. Create the token file (it's gitignored) and allow the lab as a private target:

   ```sh
   cp lab/verify-token.example.txt lab/verify-token.txt
   ```

   In `.env`, set:

   ```sh
   ALLOWED_PRIVATE_TARGETS=lab.reconops.test
   ```

2. Start the stack with the lab:

   ```sh
   docker compose --profile lab up -d --build
   ```

3. Create the target and copy `verification.token` from the response:

   ```sh
   curl -s -X POST http://127.0.0.1:3000/targets \
     -H 'Content-Type: application/json' \
     -d '{"value": "lab.reconops.test", "type": "domain"}'
   ```

4. Replace the contents of `lab/verify-token.txt` with that token. nginx
   serves it at `/.well-known/reconops-verify.txt` right away, no restart needed.

5. Verify ownership over HTTP (DNS can't work here: Docker's DNS has no TXT
   records). Use the target `id` from step 3:

   ```sh
   curl -s -X POST http://127.0.0.1:3000/targets/<id>/verify \
     -H 'Content-Type: application/json' -d '{"method": "http"}'
   ```

   The response has `"verified": true`. A `422 {"verified": false}` means the
   file doesn't match the token yet.

6. Scan it:

   ```sh
   curl -s -X POST http://127.0.0.1:3000/scans \
     -H 'Content-Type: application/json' -d '{"targetId": "<id>"}'
   ```

   A scan of the lab takes about 5 minutes, most of it Nuclei. Then
   `curl -s http://127.0.0.1:3000/scans/<scan id>` returns its status, the
   ports Nmap found, and Nuclei's findings, most severe first.

Stop just the lab with `docker compose --profile lab stop lab juice-shop`, or
everything with `docker compose --profile lab down`.

## Running tests

Each package has its own tests. They use in-memory fakes for Postgres, Redis
and the queue, so no running services are needed.

```sh
cd api    && npm ci && npm test     # node:test + supertest
cd worker && npm ci && npm test     # node:test
cd web    && npm ci && npm test     # vitest + Testing Library
cd web    && npm run lint           # oxlint
```

The issue rules (dedup, fix, reopen, backfill) are also tested against a real
Postgres. Point `TEST_DATABASE_URL` at any server you can create databases
on: the tests make their own throwaway database, apply every migration, and
drop it afterwards, so they never touch existing data.

```sh
cd worker && TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/postgres npm run test:db
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push
and pull request. It runs the api, worker and web tests, web lint and build,
validates `docker compose` and builds all images (including the checksummed
Nuclei download), applies every migration against a real Postgres, rolls them
all back and applies them again, then runs the database tests.

## Screenshots

All taken against the local lab.

The dashboard is [at the top](#reconops).

**Targets.** Add a domain or IP; the badge shows whether ownership is verified.

![Targets list with verified and unverified badges and the add form](docs/screenshots/targets.png)

**Target.** How to prove ownership (DNS TXT or an HTTP file, with copy
buttons), the Verify button, Start scan and the target's recent scans.

![Target page with verification instructions, Verify, Start scan and recent scans](docs/screenshots/target.png)

**Target issues.** Each problem once, across all of the target's scans, with
its status and when it was first and last seen (each a link to that scan).

![Target issues: open and fixed issues with severity, first seen and last seen](docs/screenshots/target-issues.png)

**Scan.** Updates every 3 seconds until the scan finishes: timings, open ports,
and findings sorted by severity. Everything from Nuclei is shown as plain
text, and `matched at` is only a link for http(s) URLs. Those URLs use the
target's hostname rather than the IP the worker connected to.

![Scan page with open ports and findings sorted by severity](docs/screenshots/scan.png)

**Status.** Polls `/api/health` and shows each dependency's state.

![Status page with Postgres and Redis both OK](docs/screenshots/1-ok.png)

![Status page showing Redis in error while Postgres is OK](docs/screenshots/2-degraded-redis-down.png)

![Status page showing the API cannot be reached](docs/screenshots/3-api-unreachable.png)

## Roadmap

- [x] **M1: Foundation.** Compose stack, migrations, health checks, scan
  queue with idempotent status updates, status page, CI.
- [x] **M2: Ownership verification + real scans.** Verify target
  ownership (DNS or HTTP) with SSRF protection. Run real Nmap and Nuclei
  scans and store their ports and findings. Scans against unverified targets
  are rejected.
- [x] **M3: Findings storage + dashboard.** Scan results stored as
  structured ports and findings. A web UI to add and verify targets, start
  scans, watch them live and browse their findings, plus a dashboard with
  totals across targets.
- [x] **M4: Finding deduplication.** Findings folded into one issue per
  problem per target, open or fixed across scans, with a backfill of older
  scans. The dashboard counts open issues.

## Known limitations

- **Some findings flip between two issues.** Nuclei's `swagger-api` template
  tries several paths and reports whichever answered, so on the lab it
  alternates between `/api-docs/swagger.json` and `/api-docs/swagger.yaml`.
  The path is part of the fingerprint, so that's two issues: one open, one
  fixed, swapping on each scan. The open count stays right.
- **No authentication yet.** Anyone who can reach the web UI or the API can
  add targets and start scans. Run it locally only; it publishes its ports on
  `127.0.0.1` for that reason. Don't expose it to a network.
- **DNS verification can't be tried on the lab.** Docker's embedded DNS
  serves no TXT records, so the lab target can only be verified over HTTP
  (the token file). DNS TXT verification works for real domains.

## Future ideas

- **Scan diffing + scheduled rescans** (was M5). Show what each scan changed
  (*new*, *fixed*, *still open*), building on the issues table, and rescan
  targets on a schedule.
- **Auth, roles and a deployed demo** (was M6). User accounts, role-based
  access, and a public demo instance.

## License

[MIT](LICENSE)


