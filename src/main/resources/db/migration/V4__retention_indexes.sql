CREATE INDEX audit_events_retention_idx ON audit_events(received_at,occurred_at);
CREATE INDEX access_tokens_expiry_idx ON access_tokens(expires_at,jti);
CREATE INDEX password_challenges_expiry_idx ON password_change_challenges(expires_at,jti);
CREATE INDEX sessions_expiry_idx ON sessions(absolute_expires_at,id);
CREATE INDEX login_attempts_window_idx ON login_attempts(window_started_at);
