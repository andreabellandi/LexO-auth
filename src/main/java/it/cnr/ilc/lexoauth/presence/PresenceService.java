package it.cnr.ilc.lexoauth.presence;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.config.PresenceProperties;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

/** Global session presence. Browser connectivity and human activity are separate signals. */
@Service
public class PresenceService {
    public enum Status { ACTIVE, IDLE }
    public record Person(UUID userId,String username,String displayName,Status status) {}
    public record Snapshot(Instant asOf,int count,List<Person> users) {}
    private final JdbcTemplate db;
    private final AuthProperties auth;
    private final PresenceProperties presence;
    private final LiveIdentity identity;
    public PresenceService(JdbcTemplate db,AuthProperties auth,PresenceProperties presence,LiveIdentity identity) {
        this.db=db;this.auth=auth;this.presence=presence;this.identity=identity;
    }
    @Transactional public void heartbeat(LiveIdentity.Principal original) {
        var p=identity.current(original.claims());
        db.update("UPDATE sessions SET last_seen_at=now() WHERE id=? AND revoked_at IS NULL "
                + "AND absolute_expires_at>now() AND last_refresh_at>now()-(? * interval '1 second') "
                + "AND last_seen_at<=now()-interval '15 seconds'",p.claims().sid(),auth.refreshIdleTtlSeconds());
    }
    @Transactional public void activity(LiveIdentity.Principal original) {
        var p=identity.current(original.claims());
        db.update("UPDATE sessions SET last_activity_at=now(),last_seen_at=now() WHERE id=? AND revoked_at IS NULL "
                + "AND absolute_expires_at>now() AND last_refresh_at>now()-(? * interval '1 second') "
                + "AND (last_activity_at<=now()-interval '15 seconds' OR last_seen_at<=now()-interval '15 seconds')",
                p.claims().sid(),auth.refreshIdleTtlSeconds());
    }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Snapshot online() {
        Instant asOf=db.queryForObject("SELECT now()",Timestamp.class).toInstant();
        var users=db.query("SELECT u.id,u.username,coalesce(u.display_name,u.username) AS display_name, "
                + "bool_or(s.last_seen_at>now()-(? * interval '1 second') "
                + "AND s.last_activity_at>now()-(? * interval '1 second')) AS active "
                + "FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.state='ACTIVE' AND NOT u.must_change_password "
                + "AND s.revoked_at IS NULL AND s.absolute_expires_at>now() "
                + "AND s.last_refresh_at>now()-(? * interval '1 second') "
                + "GROUP BY u.id,u.username,u.display_name ORDER BY u.username,u.id",
                (rs,n)->new Person(rs.getObject("id",UUID.class),rs.getString("username"),rs.getString("display_name"),
                        rs.getBoolean("active")?Status.ACTIVE:Status.IDLE),
                auth.presenceOnlineWindowSeconds(),presence.idleAfterSeconds(),auth.refreshIdleTtlSeconds());
        return new Snapshot(asOf,users.size(),users);
    }
}
