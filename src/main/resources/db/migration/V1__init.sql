CREATE TABLE users (
 id uuid PRIMARY KEY, username varchar(64) NOT NULL,
 password_hash text NOT NULL,
 role varchar(20) NOT NULL CHECK (role IN ('ADMINISTRATOR','REVIEWER','EDITOR','VIEWER')),
 state varchar(12) NOT NULL CHECK (state IN ('ACTIVE','DISABLED','DELETED')),
 display_name varchar(120), email varchar(254), must_change_password boolean NOT NULL DEFAULT true,
 authz_version bigint NOT NULL DEFAULT 1, row_version bigint NOT NULL DEFAULT 1,
 created_by uuid REFERENCES users(id), created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(), last_login_at timestamptz, deleted_at timestamptz,
 CHECK (username = lower(username) AND username ~ '^[a-z0-9][a-z0-9._-]{2,63}$')
);
CREATE UNIQUE INDEX users_username_uq ON users(lower(username));
CREATE TABLE resource_catalog (
 uri text COLLATE "C" PRIMARY KEY CHECK (length(uri) BETWEEN 1 AND 2048),
 kind varchar(12) NOT NULL CHECK (kind IN ('LEXICON','DICTIONARY')), label text,
 active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(), last_verified_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE user_resources (
 user_id uuid NOT NULL REFERENCES users(id), resource_uri text COLLATE "C" NOT NULL REFERENCES resource_catalog(uri),
 assigned_by uuid NOT NULL REFERENCES users(id), assigned_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (user_id,resource_uri)
);
CREATE INDEX user_resources_uri_idx ON user_resources(resource_uri);
CREATE TABLE sessions (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL DEFAULT now(),
 absolute_expires_at timestamptz NOT NULL, last_refresh_at timestamptz NOT NULL DEFAULT now(),
 last_seen_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz, revoked_reason text
);
CREATE INDEX sessions_user_idx ON sessions(user_id,revoked_at,absolute_expires_at);
CREATE INDEX sessions_presence_idx ON sessions(last_seen_at);
CREATE TABLE refresh_tokens (
 id uuid PRIMARY KEY, family_id uuid NOT NULL, session_id uuid NOT NULL REFERENCES sessions(id),
 token_hash bytea NOT NULL UNIQUE, issued_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 used_at timestamptz, revoked_at timestamptz, replaced_by uuid REFERENCES refresh_tokens(id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX refresh_tokens_session_idx ON refresh_tokens(session_id,expires_at);
CREATE TABLE access_tokens (
 jti uuid PRIMARY KEY, session_id uuid NOT NULL REFERENCES sessions(id), issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL, revoked_at timestamptz
);
CREATE INDEX access_tokens_session_idx ON access_tokens(session_id,expires_at,revoked_at);
CREATE INDEX access_tokens_revoked_idx ON access_tokens(revoked_at,expires_at);
CREATE TABLE password_change_challenges (
 jti uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id), session_id uuid NOT NULL,
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, used_at timestamptz
);
CREATE TABLE login_attempts (
 principal_key char(64) NOT NULL, ip_key char(64) NOT NULL,
 window_started_at timestamptz NOT NULL, failed_count int NOT NULL CHECK (failed_count >= 0),
 blocked_until timestamptz, PRIMARY KEY (principal_key,ip_key)
);
CREATE INDEX login_attempts_blocked_idx ON login_attempts(blocked_until);
CREATE TABLE resource_sync_runs (
 sync_id uuid PRIMARY KEY, started_at timestamptz NOT NULL DEFAULT now(), completed_at timestamptz,
 status varchar(16) NOT NULL CHECK (status IN ('OPEN','COMPLETED','ABORTED'))
);
CREATE INDEX resource_sync_runs_status_idx ON resource_sync_runs(status,started_at);
CREATE TABLE resource_sync_items (
 sync_id uuid NOT NULL REFERENCES resource_sync_runs(sync_id), uri text COLLATE "C" NOT NULL,
 kind varchar(12) NOT NULL CHECK (kind IN ('LEXICON','DICTIONARY')), label text,
 PRIMARY KEY(sync_id,uri)
);
CREATE INDEX resource_sync_items_uri_idx ON resource_sync_items(uri);
CREATE TABLE audit_events (
 event_id uuid PRIMARY KEY, payload_hash char(64) NOT NULL, occurred_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(), actor_user_id uuid REFERENCES users(id),
 actor_username text, session_id uuid, event_type varchar(40) NOT NULL,
 result varchar(20) NOT NULL, source varchar(20) NOT NULL, resource_uri text,
 owner_uris jsonb NOT NULL DEFAULT '[]', request_id text NOT NULL, operation_id uuid,
 changes jsonb, details jsonb
);
CREATE INDEX audit_events_actor_idx ON audit_events(actor_user_id,occurred_at DESC,event_id DESC);
CREATE INDEX audit_events_resource_idx ON audit_events(resource_uri,occurred_at DESC);
CREATE INDEX audit_events_time_idx ON audit_events(occurred_at DESC,event_id DESC);
CREATE TABLE security_events (
 id uuid PRIMARY KEY, occurred_at timestamptz NOT NULL DEFAULT now(), type varchar(40) NOT NULL,
 actor_user_id uuid REFERENCES users(id), principal_key char(64), ip_key char(64),
 request_id text NOT NULL, result varchar(20) NOT NULL, reason_code text
);
CREATE INDEX security_events_time_idx ON security_events(occurred_at DESC);
