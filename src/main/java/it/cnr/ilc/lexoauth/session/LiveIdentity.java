package it.cnr.ilc.lexoauth.session;

import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.user.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
public class LiveIdentity {
    public record Principal(User user,TokenCodec.Claims claims) {}
    private final JdbcTemplate db;
    private final TokenCodec tokens;
    private final AuthProperties properties;
    public LiveIdentity(JdbcTemplate db,TokenCodec tokens,AuthProperties properties) { this.db=db; this.tokens=tokens; this.properties=properties; }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Principal authenticate(String token,boolean setupAllowed) {
        var claims=tokens.verify(token,setupAllowed); return current(claims);
    }
    public Principal current(TokenCodec.Claims c) {
        if(c.setup()) {
            var users=db.query("SELECT u.* FROM password_change_challenges p JOIN users u ON u.id=p.user_id "
                    + "WHERE p.jti=? AND p.session_id=? AND p.user_id=? AND p.used_at IS NULL AND p.expires_at>now() "
                    + "AND u.state='ACTIVE' AND u.must_change_password",User::map,c.jti(),c.sid(),c.userId());
            if(users.isEmpty()) throw new ApiException(401,"INVALID_TOKEN");
            return new Principal(users.getFirst(),c);
        }
        var rows=db.query("SELECT u.*,s.revoked_at AS session_revoked,s.absolute_expires_at,s.last_refresh_at,a.revoked_at AS token_revoked "
                + "FROM access_tokens a JOIN sessions s ON s.id=a.session_id JOIN users u ON u.id=s.user_id "
                + "WHERE a.jti=? AND s.id=? AND u.id=? AND a.expires_at>now()",(rs,n)-> {
            if(rs.getTimestamp("session_revoked")!=null || !"ACTIVE".equals(rs.getString("state"))
                    || rs.getBoolean("must_change_password") || rs.getTimestamp("absolute_expires_at").toInstant().isBefore(java.time.Instant.now())
                    || rs.getTimestamp("last_refresh_at").toInstant().plusSeconds(properties.refreshIdleTtlSeconds()).isBefore(java.time.Instant.now()))
                throw new ApiException(401,"SESSION_REVOKED");
            if(rs.getTimestamp("token_revoked")!=null) throw new ApiException(401,"TOKEN_REVOKED");
            return new Principal(User.map(rs,n),c);
        },c.jti(),c.sid(),c.userId());
        return rows.stream().findFirst().orElseThrow(()->new ApiException(401,"INVALID_TOKEN"));
    }
    public static void admin(Principal principal) {
        if(principal==null || principal.user().role()!=Role.ADMINISTRATOR || principal.claims().setup()) throw new ApiException(403,"FORBIDDEN");
    }
}
