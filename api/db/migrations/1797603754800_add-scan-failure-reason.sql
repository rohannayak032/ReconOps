-- Up Migration

-- Why a scan failed, e.g. 'target not verified'. NULL for scans that didn't fail
-- (and for failures recorded before this column existed).
ALTER TABLE scans ADD COLUMN failure_reason text;

-- Down Migration

ALTER TABLE scans DROP COLUMN failure_reason;
