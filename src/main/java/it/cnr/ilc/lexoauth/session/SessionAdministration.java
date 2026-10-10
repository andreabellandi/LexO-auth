package it.cnr.ilc.lexoauth.session;

import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.user.*;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
public class SessionAdministration {
    public record Revoke(UUID sessionId,Boolean all,String reason) {}
    public record SessionView(UUID id,Instant createdAt,Instant absoluteExpiresAt,Instant lastRefreshAt,
                              Instant lastSeenAt,Instant revokedAt,String revokedReason,boolean active) {}
    public record RevokedView(UUID jti,Instant expiresAt) {}
    public record RevokedPage(Instant asOf,List<RevokedView> items,String nextCursor) {}
    private final JdbcTemplate db;
    private final NamedParameterJdbcTemplate named;
    private final LiveIdentity identity;
    private final UserRepository users;
    private final Revocations revocations;
    private final LocalAudit audit;
    private final CursorCodec cursors;
    private final it.cnr.ilc.lexoauth.config.AuthProperties properties;
    private final it.cnr.ilc.lexoauth.audit.AuditSanitizer sanitizer;
    public SessionAdministration(JdbcTemplate db,NamedParameterJdbcTemplate named,LiveIdentity identity,UserRepository users,
                                 Revocations revocations,LocalAudit audit,CursorCodec cursors,it.cnr.ilc.lexoauth.config.AuthProperties properties,
                                 it.cnr.ilc.lexoauth.audit.AuditSanitizer sanitizer) {
        this.db=db;this.named=named;this.identity=identity;this.users=users;this.revocations=revocations;this.audit=audit;this.cursors=cursors;this.properties=properties;this.sanitizer=sanitizer;
    }
    private static Instant instant(java.sql.ResultSet rs,String column) throws java.sql.SQLException {
        Timestamp value=rs.getTimestamp(column);return value==null?null:value.toInstant();
    }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Map<String,Object> list(LiveIdentity.Principal original,UUID userId,int page,int size) {
        LiveIdentity.admin(identity.current(original.claims())); users.get(userId,false);
        if(page<0 || page>1000000 || size<1 || size>100) throw new ApiException(400,"INVALID_REQUEST");
        var items=db.query("SELECT *, (revoked_at IS NULL AND absolute_expires_at>now() AND last_refresh_at>now()-(? * interval '1 second')) AS active "
                + "FROM sessions WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?",
                (rs,n)->new SessionView(rs.getObject("id",UUID.class),instant(rs,"created_at"),instant(rs,"absolute_expires_at"),instant(rs,"last_refresh_at"),
                        instant(rs,"last_seen_at"),instant(rs,"revoked_at"),rs.getString("revoked_reason"),rs.getBoolean("active")),properties.refreshIdleTtlSeconds(),userId,size,(long)page*size);
        return Map.of("items",items,"page",page,"size",size,"total",db.queryForObject("SELECT count(*) FROM sessions WHERE user_id=?",Long.class,userId));
    }
    @Transactional public void revoke(LiveIdentity.Principal original,UUID userId,Revoke request,String requestId) {
        if(request==null || (request.sessionId()!=null)==Boolean.TRUE.equals(request.all())
                || (request.all()!=null && !Boolean.TRUE.equals(request.all())) || request.reason()==null
                || !request.reason().matches("[A-Za-z0-9._-]{1,120}")) throw new ApiException(400,"INVALID_REQUEST");
        users.lockAdmins(); var actor=identity.current(original.claims());LiveIdentity.admin(actor); users.get(userId,true);
        String reason=sanitizer.safeText(request.reason());
        List<UUID> candidates;
        if(request.sessionId()!=null) {
            candidates=db.queryForList("SELECT id FROM sessions WHERE id=? AND user_id=?",UUID.class,request.sessionId(),userId);
            if(candidates.isEmpty()) throw new ApiException(404,"SESSION_NOT_FOUND");
        } else candidates=db.queryForList("SELECT id FROM sessions WHERE user_id=? ORDER BY id",UUID.class,userId);
        for(UUID sid:candidates) {
            var states=db.queryForList("SELECT revoked_at IS NULL FROM sessions WHERE id=? FOR UPDATE",Boolean.class,sid);
            if(states.isEmpty()) {
                if(request.sessionId()!=null) throw new ApiException(404,"SESSION_NOT_FOUND");
                continue; // Retention may have removed an expired candidate after enumeration.
            }
            boolean active=states.getFirst();
            revocations.session(sid,reason);
            if(active) audit.record(actor.user(),actor.claims().sid(),"SESSION_REVOKED",userId,requestId,Map.of("revokedSessionId",sid.toString(),"reason",reason));
        }
        if(Boolean.TRUE.equals(request.all())) revocations.all(userId,reason);
    }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public RevokedPage revoked(Instant since,String cursor,int limit) {
        if(limit<1 || limit>1000) throw new ApiException(400,"INVALID_REQUEST");
        Instant start=since==null?Instant.EPOCH:since;
        var p=cursors.read(cursor,"revoked:"+start);
        var params=new HashMap<String,Object>();params.put("since",Timestamp.from(start));params.put("asOf",Timestamp.from(p.asOf()));params.put("limit",limit+1);
        String keyset="";
        if(p.time()!=null) { keyset=" AND (revoked_at,jti)>(:time,:id)";params.put("time",Timestamp.from(p.time()));params.put("id",p.id()); }
        var rows=named.query("SELECT jti,expires_at,revoked_at FROM access_tokens WHERE revoked_at IS NOT NULL AND revoked_at>=:since AND revoked_at<=:asOf "
                + "AND expires_at>now()"+keyset+" ORDER BY revoked_at,jti LIMIT :limit",params,
                (rs,n)->Map.entry(new RevokedView(rs.getObject("jti",UUID.class),instant(rs,"expires_at")),instant(rs,"revoked_at")));
        boolean more=rows.size()>limit;var selected=rows.subList(0,Math.min(rows.size(),limit));
        String next=more?cursors.next(selected.getLast().getValue(),selected.getLast().getKey().jti(),p):null;
        return new RevokedPage(p.asOf(),selected.stream().map(Map.Entry::getKey).toList(),next);
    }
}
