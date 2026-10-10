ALTER TABLE sessions ADD COLUMN last_activity_at timestamptz;
-- Existing heartbeats did not identify human interactions. Preserve the actual login time.
UPDATE sessions SET last_activity_at=created_at;
ALTER TABLE sessions ALTER COLUMN last_activity_at SET DEFAULT now();
ALTER TABLE sessions ALTER COLUMN last_activity_at SET NOT NULL;
