-- Up Migration

CREATE TABLE targets (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  value       text        NOT NULL,
  type        text        NOT NULL CHECK (type IN ('domain', 'ip', 'cidr')),
  verified    boolean     NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT targets_value_key UNIQUE (value)
);

CREATE TABLE scans (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  target_id    uuid        NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
  status       text        NOT NULL DEFAULT 'queued'
                           CHECK (status IN ('queued', 'running', 'done', 'failed')),
  started_at   timestamptz,
  finished_at  timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX scans_target_id_idx ON scans (target_id);

-- Down Migration

DROP TABLE scans;
DROP TABLE targets;
