package it.cnr.ilc.lexoauth.session;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class Revocations {
    private final JdbcTemplate db;
    public Revocations(JdbcTemplate db) { this.db=db; }
    /** Caller holds the user row lock before the session lock, in a transaction. */
    public void session(UUID sid,String reason) {
        db.queryForList("SELECT id FROM sessions WHERE id=? FOR UPDATE",sid);
        db.update("UPDATE sessions SET revoked_at=coalesce(revoked_at,now()),revoked_reason=coalesce(revoked_reason,?) WHERE id=?",reason,sid);
        db.update("UPDATE refresh_tokens SET revoked_at=coalesce(revoked_at,now()) WHERE session_id=?",sid);
        db.update("UPDATE access_tokens SET revoked_at=coalesce(revoked_at,now()) WHERE session_id=? AND expires_at>now()",sid);
    }
    public void all(UUID user,String reason) {
        for(UUID sid:db.queryForList("SELECT id FROM sessions WHERE user_id=? ORDER BY id",UUID.class,user)) session(sid,reason);
        db.update("UPDATE password_change_challenges SET used_at=coalesce(used_at,now()) WHERE user_id=?",user);
    }
}
