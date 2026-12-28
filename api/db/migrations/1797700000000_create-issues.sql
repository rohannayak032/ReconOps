-- Up Migration

-- One row per unique problem per target, across all its scans. The worker
-- fills it from scan_findings after every finished scan (worker/src/issues.js),
-- and its first run after this migration backfills it from existing scans.
--
-- fingerprint: sha256 hex of template_id, matcher_name and the normalized
-- matched_at (see normalizeMatchedAt), so the same problem found on another
-- scan, or spelled with the IP instead of the hostname, is the same issue.
CREATE TABLE issues (
  id                  bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  target_id           uuid        NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
  fingerprint         text        NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  template_id         text        NOT NULL CHECK (length(template_id) <= 200),
  matcher_name        text        NOT NULL DEFAULT '' CHECK (length(matcher_name) <= 200),
  matched_at          text        NOT NULL CHECK (length(matched_at) <= 2000), -- normalized
  name                text        NOT NULL CHECK (length(name) <= 500),
  severity            text        NOT NULL
                                  CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
  status              text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed')),
  -- "Seen" times are the created_at of the scan that saw it, so they follow
  -- the order scans were started in, not the order they happened to finish.
  first_seen_scan_id  uuid        REFERENCES scans (id) ON DELETE SET NULL,
  first_seen_at       timestamptz NOT NULL,
  last_seen_scan_id   uuid        REFERENCES scans (id) ON DELETE SET NULL,
  last_seen_at        timestamptz NOT NULL,
  -- When the first done scan that no longer found it was started.
  fixed_at            timestamptz,
  CONSTRAINT issues_target_fingerprint_key UNIQUE (target_id, fingerprint),
  CONSTRAINT issues_fixed_at_check CHECK ((status = 'fixed') = (fixed_at IS NOT NULL))
);

-- The dashboard counts open issues by severity.
CREATE INDEX issues_open_severity_idx ON issues (severity) WHERE status = 'open';

-- Set once a finished scan's findings are in issues. NULL = still to do, which
-- is how the backfill finds the scans that existed before this migration.
ALTER TABLE scans ADD COLUMN issues_synced_at timestamptz;

-- Down Migration

ALTER TABLE scans DROP COLUMN issues_synced_at;
DROP TABLE issues;
