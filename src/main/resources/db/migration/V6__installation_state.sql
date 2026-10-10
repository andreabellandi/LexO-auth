CREATE TABLE installation_state (
 id boolean PRIMARY KEY DEFAULT true CHECK (id),
 token_hash bytea CHECK (token_hash IS NULL OR octet_length(token_hash)=32),
 token_expires_at timestamptz,
 completed_at timestamptz,
 administrator_id uuid REFERENCES users(id),
 CHECK ((token_hash IS NULL) = (token_expires_at IS NULL)),
 CHECK (completed_at IS NULL OR token_hash IS NULL)
);
-- Upgrades of an installed database must never reopen the first-installation flow.
INSERT INTO installation_state(id,completed_at,administrator_id)
SELECT true,CASE WHEN id IS NULL THEN NULL ELSE now() END,id FROM
 (SELECT (SELECT id FROM users WHERE role='ADMINISTRATOR' ORDER BY created_at,id LIMIT 1) AS id) initial;
