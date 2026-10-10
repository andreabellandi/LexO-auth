package it.cnr.ilc.lexoauth.session;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class Revocations {
    private final JdbcTemplate db;
    private final it.cnr.ilc.lexoauth.audit.LocalAudit audit;
    private final it.cnr.ilc.lexoauth.security.AuthMetrics metrics;
    public Revocations(JdbcTemplate db,it.cnr.ilc.lexoauth.audit.LocalAudit audit,it.cnr.ilc.lexoauth.security.AuthMetrics metrics) { this.db=db;this.audit=audit;this.metrics=metrics; }
    /** Caller holds the user row lock before the session lock, in a transaction. */
    public void session(UUID sid,String reason) {
        var rows=db.queryForList("SELECT user_id FROM sessions WHERE id=? FOR UPDATE",UUID.class,sid);
        int changed=db.update("UPDATE sessions SET revoked_at=now(),revoked_reason=? WHERE id=? AND revoked_at IS NULL",reason,sid);
        db.update("UPDATE refresh_tokens SET revoked_at=coalesce(revoked_at,now()) WHERE session_id=?",sid);
        db.update("UPDATE access_tokens SET revoked_at=coalesce(revoked_at,now()) WHERE session_id=? AND expires_at>now()",sid);
        if(changed>0) {
            metrics.committed("auth_revocation");
            String requestId=org.slf4j.MDC.get("requestId");
            audit.securityOutcome(rows.getFirst(),"SESSION_REVOKED",null,null,requestId==null?"session-revocation":requestId,"SESSION_REVOKED","SUCCESS");
        }
    }
    public void all(UUID user,String reason) {
        for(UUID sid:db.queryForList("SELECT id FROM sessions WHERE user_id=? ORDER BY id",UUID.class,user)) session(sid,reason);
        db.update("UPDATE password_change_challenges SET used_at=coalesce(used_at,now()) WHERE user_id=?",user);
    }
}
