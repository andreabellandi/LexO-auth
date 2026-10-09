-- Preserve root mutations that occur after a complete RDF enumeration has started.
CREATE TABLE catalog_revision (
 id smallint PRIMARY KEY CHECK (id = 1), revision bigint NOT NULL CHECK (revision >= 0)
);
INSERT INTO catalog_revision(id,revision) VALUES(1,0);
ALTER TABLE resource_catalog ADD COLUMN catalog_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE resource_sync_runs ADD COLUMN base_revision bigint NOT NULL DEFAULT 0;
CREATE INDEX audit_events_target_user_idx ON audit_events ((details->>'targetUserId'),occurred_at DESC,event_id DESC);
CREATE INDEX access_tokens_revoked_cursor_idx ON access_tokens(revoked_at,jti) WHERE revoked_at IS NOT NULL;
