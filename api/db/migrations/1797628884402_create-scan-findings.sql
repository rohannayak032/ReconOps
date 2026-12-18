-- Up Migration

-- What Nuclei found on a scan's HTTP(S) ports. Text fields are capped by the
-- worker before they get here, and the CHECKs back that up. The unique index lets
-- the worker upsert, so a retried scan never stores duplicates.
CREATE TABLE scan_findings (
  id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  scan_id       uuid        NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
  template_id   text        NOT NULL CHECK (length(template_id) <= 200),
  name          text        NOT NULL CHECK (length(name) <= 500),
  severity      text        NOT NULL
                            CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')),
  matched_at    text        NOT NULL CHECK (length(matched_at) <= 2000), -- URL (or host:port) it matched on
  matcher_name  text        NOT NULL DEFAULT '' CHECK (length(matcher_name) <= 200), -- '' when the template has none
  description   text        CHECK (length(description) <= 2000),
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- md5(matched_at), not matched_at itself: a long URL could be bigger than a
-- btree index entry is allowed to be.
CREATE UNIQUE INDEX scan_findings_unique
  ON scan_findings (scan_id, template_id, matcher_name, md5(matched_at));

-- Down Migration

DROP TABLE scan_findings;
