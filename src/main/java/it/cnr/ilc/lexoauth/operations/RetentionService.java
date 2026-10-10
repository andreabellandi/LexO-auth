package it.cnr.ilc.lexoauth.operations;

import it.cnr.ilc.lexoauth.config.RetentionProperties;
import it.cnr.ilc.lexoauth.config.SecurityProperties;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Bounded transactions; preserve all refresh ancestors until their session expires. */
@Service
public class RetentionService {
    private final JdbcTemplate db;
    private final RetentionProperties properties;
    private final SecurityProperties security;
    private final it.cnr.ilc.lexoauth.config.InstallationProperties installation;

    public RetentionService(JdbcTemplate db,RetentionProperties properties,SecurityProperties security,it.cnr.ilc.lexoauth.config.InstallationProperties installation) {
        this.db=db;this.properties=properties;this.security=security;
        this.installation=installation;
    }

    @Transactional(timeout=30)
    public Map<String,Integer> clean() {
        if(!properties.enabled() || !Boolean.TRUE.equals(db.queryForObject(
                "SELECT pg_try_advisory_xact_lock(704198260104::bigint)",Boolean.class))) return Map.of();
        var counts=new LinkedHashMap<String,Integer>();
        int batch=properties.batchSize();
        counts.put("audit_events",db.update("""
                WITH expired AS (
                  SELECT event_id FROM audit_events
                  WHERE occurred_at < now()-make_interval(months => ?)
                    AND received_at < now()-make_interval(months => ?)
                  ORDER BY occurred_at,event_id LIMIT ? FOR UPDATE SKIP LOCKED
                ) DELETE FROM audit_events a USING expired e WHERE a.event_id=e.event_id
                """,properties.auditMonths(),properties.auditMonths(),batch));
        counts.put("security_events",db.update("""
                WITH expired AS (
                  SELECT id FROM security_events WHERE occurred_at < now()-make_interval(days => ?)
                  ORDER BY occurred_at,id LIMIT ? FOR UPDATE SKIP LOCKED
                ) DELETE FROM security_events s USING expired e WHERE s.id=e.id
                """,properties.securityDays(),batch));
        counts.put("access_tokens",db.update("""
                WITH expired AS (
                  SELECT jti FROM access_tokens WHERE expires_at < now()-make_interval(hours => ?)
                  ORDER BY expires_at,jti LIMIT ? FOR UPDATE SKIP LOCKED
                ) DELETE FROM access_tokens a USING expired e WHERE a.jti=e.jti
                """,properties.accessHours(),batch));
        counts.put("password_change_challenges",db.update("""
                WITH expired AS (
                  SELECT jti FROM password_change_challenges WHERE expires_at < now()-make_interval(hours => ?)
                  ORDER BY expires_at,jti LIMIT ? FOR UPDATE SKIP LOCKED
                ) DELETE FROM password_change_challenges p USING expired e WHERE p.jti=e.jti
                """,properties.accessHours(),batch));

        // Lock sessions before their token rows, as refresh/revocation do. A live token
        // extends retention even if an inconsistent import has exceeded session expiry.
        var sessions=db.queryForList("""
                SELECT s.id FROM sessions s
                WHERE s.absolute_expires_at < now()-make_interval(days => ?)
                  AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.session_id=s.id
                      AND r.expires_at >= now()-make_interval(days => ?))
                  AND NOT EXISTS (SELECT 1 FROM access_tokens a WHERE a.session_id=s.id
                      AND a.expires_at >= now()-make_interval(hours => ?))
                ORDER BY s.id LIMIT ? FOR UPDATE OF s SKIP LOCKED
                """,UUID.class,properties.sessionDays(),properties.sessionDays(),properties.accessHours(),batch);
        int refresh=0,access=0,removed=0;
        for(UUID session:sessions) {
            // One DELETE removes the full self-referencing replacement chain. Never
            // remove individual expired ancestors while a session can still refresh.
            refresh+=db.update("DELETE FROM refresh_tokens WHERE session_id=?",session);
            access+=db.update("DELETE FROM access_tokens WHERE session_id=?",session);
            removed+=db.update("DELETE FROM sessions WHERE id=?",session);
        }
        counts.put("refresh_tokens",refresh);
        counts.merge("access_tokens",access,Integer::sum);
        counts.put("sessions",removed);
        counts.put("login_attempts",db.update("""
                WITH expired AS (
                  SELECT principal_key,ip_key FROM login_attempts
                  WHERE window_started_at < now()-make_interval(secs => ?)-make_interval(hours => ?)
                    AND (blocked_until IS NULL OR blocked_until < now()-make_interval(hours => ?))
                  ORDER BY principal_key,ip_key LIMIT ? FOR UPDATE SKIP LOCKED
                ) DELETE FROM login_attempts a USING expired e
                  WHERE a.principal_key=e.principal_key AND a.ip_key=e.ip_key
                """,security.loginWindowSeconds(),properties.counterHours(),properties.counterHours(),batch));
        int requests=0;
        // Unknown scopes are deliberately preserved rather than guessing their window.
        for(var scope:Map.of("admin",security.adminWindowSeconds(),"password",security.passwordWindowSeconds(),
                "refresh",security.refreshWindowSeconds(),"installation",installation.attemptWindowSeconds()).entrySet()) {
            requests+=db.update("""
                    WITH expired AS (
                      SELECT scope,subject_key FROM request_limits WHERE scope=?
                        AND window_started_at < now()-make_interval(secs => ?)-make_interval(hours => ?)
                      ORDER BY subject_key LIMIT ? FOR UPDATE SKIP LOCKED
                    ) DELETE FROM request_limits r USING expired e
                      WHERE r.scope=e.scope AND r.subject_key=e.subject_key
                    """,scope.getKey(),scope.getValue(),properties.counterHours(),batch);
        }
        counts.put("request_limits",requests);
        return Collections.unmodifiableMap(counts);
    }
}
