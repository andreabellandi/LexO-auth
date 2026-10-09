package it.cnr.ilc.lexoauth.presence;

import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import java.time.Instant;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/presence")
public class PresenceController {
    private final JdbcTemplate db;
    private final AuthProperties properties;
    public PresenceController(JdbcTemplate db,AuthProperties properties) { this.db=db; this.properties=properties; }
    @PostMapping("/heartbeat") @ResponseStatus(HttpStatus.NO_CONTENT)
    public void heartbeat(@RequestAttribute("principal") LiveIdentity.Principal p) {
        db.update("UPDATE sessions SET last_seen_at=now() WHERE id=? AND revoked_at IS NULL AND absolute_expires_at>now() AND last_seen_at<=now()-interval '15 seconds'",p.claims().sid());
    }
    @GetMapping("/online") public Map<String,Object> online() {
        var users=db.query("SELECT DISTINCT u.id,u.username FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.state='ACTIVE' AND NOT u.must_change_password "
                + "AND s.revoked_at IS NULL AND s.absolute_expires_at>now() AND s.last_refresh_at>now()-(? * interval '1 second') "
                + "AND s.last_seen_at>now()-(? * interval '1 second') ORDER BY u.username",
                (rs,n)->Map.of("userId",rs.getObject("id"),"username",rs.getString("username")),properties.refreshIdleTtlSeconds(),properties.presenceOnlineWindowSeconds());
        return Map.of("asOf",Instant.now(),"count",users.size(),"users",users);
    }
}
