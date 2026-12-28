import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import express from 'express';
import { SCAN_JOB_OPTIONS } from './queue.js';
import { verificationUrl } from './verify.js';
import { STRICT_POLICY } from './target-policy.js';

const CHECK_TIMEOUT_MS = 2000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PG_FOREIGN_KEY_VIOLATION = '23503';
const PG_UNIQUE_VIOLATION = '23505';
// Most rows a list endpoint returns (there is no paging yet).
const LIST_LIMIT = 200;

const SCAN_STATUSES = ['queued', 'running', 'done', 'partial', 'failed'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];

// One row of totals; json_object_agg gives { key: count }. Issues are the
// deduplicated findings across all scans (see worker/src/issues.js).
const DASHBOARD_TOTALS = `
  SELECT
    (SELECT count(*)::int FROM targets) AS targets_total,
    (SELECT count(*)::int FROM targets WHERE verified_at IS NOT NULL) AS targets_verified,
    (SELECT coalesce(json_object_agg(status, n), '{}'::json)
       FROM (SELECT status, count(*)::int AS n FROM scans GROUP BY status) s) AS scans_by_status,
    (SELECT coalesce(json_object_agg(severity, n), '{}'::json)
       FROM (SELECT severity, count(*)::int AS n FROM issues WHERE status = 'open' GROUP BY severity) i)
      AS open_issues_by_severity,
    (SELECT count(*)::int FROM issues WHERE status = 'fixed') AS fixed_issues`;

const DASHBOARD_RECENT_SCANS = `
  SELECT s.id, s.target_id, t.value AS target_value, s.status, s.failure_reason,
         s.started_at, s.finished_at, s.created_at
    FROM scans s JOIN targets t ON t.id = s.target_id
   ORDER BY s.created_at DESC, s.id
   LIMIT 5`;

// { done: 3 } -> { queued: 0, running: 0, done: 3, ... } in a fixed order.
// Keys the API doesn't know about are dropped.
function zeroCounts(keys, counts) {
  return Object.fromEntries(keys.map((k) => [k, Number(counts?.[k] ?? 0)]));
}

const sum = (counts) => Object.values(counts).reduce((a, b) => a + b, 0);

// Hostname labels: letters, digits and inner hyphens, 1-63 chars, at least two labels.
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// Returns { value } with the normalized target value, or { error } for a 400.
function validateTarget(body, policy) {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return { error: 'body must be a JSON object with value and type' };
  }
  const { type } = body;
  if (type === 'cidr') {
    return { error: 'CIDR targets are not supported yet' };
  }
  if (type !== 'domain' && type !== 'ip') {
    return { error: "type must be 'domain' or 'ip'" };
  }
  if (typeof body.value !== 'string' || body.value.trim() === '') {
    return { error: 'value must be a non-empty string' };
  }
  const value = body.value.trim().toLowerCase();
  if (type === 'domain' && (!DOMAIN_RE.test(value) || isIP(value) !== 0)) {
    return { error: 'value is not a valid domain name' };
  }
  if (type === 'ip' && isIP(value) === 0) {
    return { error: 'value is not a valid IP address' };
  }
  // No loopback, private, link-local, metadata... unless ALLOWED_PRIVATE_TARGETS lists it.
  if (type === 'ip' && !policy.allowsAddress(value)) {
    return { error: 'private or reserved IP addresses are not allowed' };
  }
  return { value };
}

// How to prove ownership. DNS TXT only applies to domains, not bare IPs.
function verificationInstructions(target) {
  const token = target.verification_token;
  const instructions = {
    token,
    http: { url: verificationUrl(target.value), body: token },
  };
  if (target.type === 'domain') {
    instructions.dns = { type: 'TXT', name: target.value, value: `reconops-verify=${token}` };
  }
  return instructions;
}

// API view of a targets row: `verified` is derived from verified_at.
function toTargetResponse(row) {
  return {
    ...row,
    verified: row.verified_at !== null,
    verification: verificationInstructions(row),
  };
}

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
 * @param {{ query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> }} deps.db  e.g. a pg.Pool
 * @param {{ ping: () => Promise<unknown> }} deps.redis  e.g. an ioredis client
 * @param {{ add: (name: string, data: object, opts?: object) => Promise<unknown> }} deps.scansQueue  e.g. a BullMQ Queue
 * @param {(target: object, method: 'dns' | 'http') => Promise<boolean>} deps.checkOwnership  e.g. verify.js
 * @param {ReturnType<import('./target-policy.js').createTargetPolicy>} [deps.targetPolicy]  default: no private targets
 */
export function createApp({ db, redis, scansQueue, checkOwnership, targetPolicy = STRICT_POLICY }) {
  const app = express();
  app.use(express.json());

  app.post('/targets', async (req, res, next) => {
    try {
      const { value, error } = validateTarget(req.body, targetPolicy);
      if (error) {
        return res.status(400).json({ error });
      }

      const token = randomBytes(16).toString('hex');
      let row;
      try {
        const inserted = await db.query(
          'INSERT INTO targets (value, type, verification_token) VALUES ($1, $2, $3) RETURNING *',
          [value, req.body.type, token],
        );
        row = inserted.rows[0];
      } catch (err) {
        if (err.code === PG_UNIQUE_VIOLATION) {
          return res.status(409).json({ error: 'target already exists' });
        }
        throw err;
      }

      return res.status(201).json(toTargetResponse(row));
    } catch (err) {
      return next(err);
    }
  });

  // Newest first. A summary only: the token and instructions are on GET /targets/:id.
  app.get('/targets', async (_req, res, next) => {
    try {
      const result = await db.query(
        `SELECT id, value, type, verification_method, verified_at, created_at
           FROM targets ORDER BY created_at DESC, id LIMIT ${LIST_LIMIT}`,
      );
      return res.json(result.rows.map((row) => ({ ...row, verified: row.verified_at !== null })));
    } catch (err) {
      return next(err);
    }
  });

  app.get('/targets/:id', async (req, res, next) => {
    try {
      const { id } = req.params;
      if (!UUID_RE.test(id)) {
        return res.status(400).json({ error: 'id must be a UUID' });
      }

      const result = await db.query('SELECT * FROM targets WHERE id = $1', [id]);
      if (result.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }

      return res.json(toTargetResponse(result.rows[0]));
    } catch (err) {
      return next(err);
    }
  });

  // One target's scans, newest first, without ports and findings (see GET /scans/:id).
  app.get('/targets/:id/scans', async (req, res, next) => {
    try {
      const { id } = req.params;
      if (!UUID_RE.test(id)) {
        return res.status(400).json({ error: 'id must be a UUID' });
      }

      const target = await db.query('SELECT id FROM targets WHERE id = $1', [id]);
      if (target.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }

      const scans = await db.query(
        `SELECT id, target_id, status, failure_reason, started_at, finished_at, created_at
           FROM scans WHERE target_id = $1 ORDER BY created_at DESC, id LIMIT ${LIST_LIMIT}`,
        [id],
      );
      return res.json(scans.rows);
    } catch (err) {
      return next(err);
    }
  });

  // One target's issues: open ones first, then most severe, then most recently seen.
  app.get('/targets/:id/issues', async (req, res, next) => {
    try {
      const { id } = req.params;
      if (!UUID_RE.test(id)) {
        return res.status(400).json({ error: 'id must be a UUID' });
      }

      const target = await db.query('SELECT id FROM targets WHERE id = $1', [id]);
      if (target.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }

      const issues = await db.query(
        `SELECT id::text, template_id, matcher_name, matched_at, name, severity, status,
                first_seen_scan_id, first_seen_at, last_seen_scan_id, last_seen_at, fixed_at
           FROM issues WHERE target_id = $1
          ORDER BY status = 'open' DESC,
                   array_position(ARRAY['critical', 'high', 'medium', 'low', 'info', 'unknown'], severity),
                   last_seen_at DESC, name, id
          LIMIT ${LIST_LIMIT}`,
        [id],
      );
      return res.json(issues.rows);
    } catch (err) {
      return next(err);
    }
  });

  app.post('/targets/:id/verify', async (req, res, next) => {
    try {
      const { id } = req.params;
      if (!UUID_RE.test(id)) {
        return res.status(400).json({ error: 'id must be a UUID' });
      }
      const method = req.body?.method;
      if (method !== 'dns' && method !== 'http') {
        return res.status(400).json({ error: "method must be 'dns' or 'http'" });
      }

      const found = await db.query('SELECT * FROM targets WHERE id = $1', [id]);
      if (found.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }
      const target = found.rows[0];
      if (method === 'dns' && target.type === 'ip') {
        return res.status(400).json({ error: 'dns verification is only for domains' });
      }

      // Strictly true: a stray truthy value must never verify a target.
      const owned = (await checkOwnership(target, method)) === true;
      if (!owned) {
        return res.status(422).json({ verified: false });
      }

      const updated = await db.query(
        'UPDATE targets SET verified_at = now(), verification_method = $2 WHERE id = $1 RETURNING *',
        [id, method],
      );
      // Target deleted while the check ran.
      if (updated.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }

      return res.json(toTargetResponse(updated.rows[0]));
    } catch (err) {
      return next(err);
    }
  });

  app.post('/scans', async (req, res, next) => {
    try {
      const targetId = req.body?.targetId;
      if (typeof targetId !== 'string' || !UUID_RE.test(targetId)) {
        return res.status(400).json({ error: 'targetId must be a UUID string' });
      }

      const target = await db.query('SELECT verified_at FROM targets WHERE id = $1', [targetId]);
      if (target.rows.length === 0) {
        return res.status(404).json({ error: 'target not found' });
      }
      // Only scan what the user has proven they own.
      if (target.rows[0].verified_at == null) {
        return res.status(403).json({ error: 'target is not verified' });
      }

      let scan;
      try {
        const inserted = await db.query(
          'INSERT INTO scans (target_id) VALUES ($1) RETURNING *',
          [targetId],
        );
        scan = inserted.rows[0];
      } catch (err) {
        // Target deleted between the check and the insert.
        if (err.code === PG_FOREIGN_KEY_VIOLATION) {
          return res.status(404).json({ error: 'target not found' });
        }
        throw err;
      }

      try {
        // jobId = scan id: BullMQ ignores a second add with the same id.
        await scansQueue.add('scan', { scanId: scan.id }, { ...SCAN_JOB_OPTIONS, jobId: scan.id });
      } catch (err) {
        // No job means nothing would ever move this row out of 'queued'.
        console.error('failed to enqueue scan job:', err.message);
        await db.query('DELETE FROM scans WHERE id = $1', [scan.id]).catch((delErr) => {
          console.error(`failed to delete orphaned scan ${scan.id}:`, delErr.message);
        });
        return res.status(503).json({ error: 'could not queue scan, try again' });
      }

      return res.status(202).json(scan);
    } catch (err) {
      return next(err);
    }
  });

  app.get('/scans/:id', async (req, res, next) => {
    try {
      const { id } = req.params;
      if (!UUID_RE.test(id)) {
        return res.status(400).json({ error: 'id must be a UUID' });
      }

      const scan = await db.query('SELECT * FROM scans WHERE id = $1', [id]);
      if (scan.rows.length === 0) {
        return res.status(404).json({ error: 'scan not found' });
      }
      const ports = await db.query(
        `SELECT port, protocol, state, service, product, version
           FROM scan_ports WHERE scan_id = $1 ORDER BY protocol, port`,
        [id],
      );
      // Most severe first; ties by template, then URL, so the order is stable.
      const findings = await db.query(
        `SELECT template_id, name, severity, matched_at, matcher_name, description
           FROM scan_findings WHERE scan_id = $1
          ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info', 'unknown'], severity),
                   template_id, matched_at, matcher_name`,
        [id],
      );

      // status is queued, running, done, partial (ports saved, Nuclei failed:
      // see failure_reason) or failed.
      return res.json({ ...scan.rows[0], ports: ports.rows, findings: findings.rows });
    } catch (err) {
      return next(err);
    }
  });

  // Totals for the home page, in two queries.
  app.get('/dashboard', async (_req, res, next) => {
    try {
      const totals = await db.query(DASHBOARD_TOTALS);
      const recent = await db.query(DASHBOARD_RECENT_SCANS);
      const t = totals.rows[0];

      const byStatus = zeroCounts(SCAN_STATUSES, t.scans_by_status);
      const bySeverity = zeroCounts(SEVERITIES, t.open_issues_by_severity);
      return res.json({
        targets: { total: t.targets_total, verified: t.targets_verified },
        scans: { total: sum(byStatus), by_status: byStatus },
        issues: { open: sum(bySeverity), fixed: t.fixed_issues, by_severity: bySeverity },
        recent_scans: recent.rows,
      });
    } catch (err) {
      return next(err);
    }
  });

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

  // Malformed JSON bodies and any unexpected errors.
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'invalid JSON body' });
    }
    // Other body-parser client errors (e.g. 413 too large, 415 bad charset).
    if (err.expose && err.status >= 400 && err.status < 500) {
      return res.status(err.status).json({ error: err.message });
    }
    console.error('unhandled error:', err);
    return res.status(500).json({ error: 'internal error' });
  });

  return app;
}
