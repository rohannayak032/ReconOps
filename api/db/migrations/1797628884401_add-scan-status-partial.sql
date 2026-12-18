-- Up Migration

-- 'partial': Nmap's ports were saved, but Nuclei failed on the final attempt.
-- failure_reason then says why, e.g. 'nuclei: nuclei timed out after 900s and was killed'.
ALTER TABLE scans DROP CONSTRAINT scans_status_check;
ALTER TABLE scans ADD CONSTRAINT scans_status_check
  CHECK (status IN ('queued', 'running', 'done', 'partial', 'failed'));

-- Down Migration

UPDATE scans SET status = 'failed' WHERE status = 'partial';
ALTER TABLE scans DROP CONSTRAINT scans_status_check;
ALTER TABLE scans ADD CONSTRAINT scans_status_check
  CHECK (status IN ('queued', 'running', 'done', 'failed'));
