CREATE TABLE request_limits (
 scope varchar(40) NOT NULL,
 subject_key char(64) NOT NULL,
 window_started_at timestamptz NOT NULL,
 request_count int NOT NULL CHECK (request_count >= 0),
 PRIMARY KEY(scope,subject_key)
);
CREATE INDEX request_limits_window_idx ON request_limits(window_started_at);
-- Login keys now use a dedicated stable HMAC secret. Existing service-key-derived
-- buckets remain until retention; they cannot be translated without raw identities.
