-- Up Migration

-- Ownership verification. A target is verified once verified_at is set;
-- that column replaces the old `verified` boolean as the single source of truth.

-- Added nullable first so existing rows can be backfilled before NOT NULL.
ALTER TABLE targets ADD COLUMN verification_token text;

-- 32 hex chars of randomness (gen_random_uuid is built into Postgres 13+),
-- the same shape as the API's randomBytes(16).toString('hex').
UPDATE targets SET verification_token = replace(gen_random_uuid()::text, '-', '');

ALTER TABLE targets ALTER COLUMN verification_token SET NOT NULL;

ALTER TABLE targets
  ADD COLUMN verification_method text
    CONSTRAINT targets_verification_method_check
    CHECK (verification_method IN ('dns', 'http')),
  ADD COLUMN verified_at timestamptz;

-- Carry over any target already marked verified, so dropping the column loses nothing.
UPDATE targets SET verified_at = now() WHERE verified;

ALTER TABLE targets DROP COLUMN verified;

-- Down Migration

ALTER TABLE targets ADD COLUMN verified boolean NOT NULL DEFAULT false;

UPDATE targets SET verified = (verified_at IS NOT NULL);

ALTER TABLE targets
  DROP COLUMN verified_at,
  DROP COLUMN verification_method,
  DROP COLUMN verification_token;
