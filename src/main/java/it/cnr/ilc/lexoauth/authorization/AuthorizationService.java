package it.cnr.ilc.lexoauth.authorization;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.user.Role;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;

@Service
public class AuthorizationService {
    public enum Operation { READ, WRITE, LOCK, ROOT_MANAGE, ADMIN_ONLY }
    public record Check(Operation operation,List<String> resourceUris) {}
    public record Decision(boolean allowed,String reasonCode,UUID userId,String username,Role role,long authzVersion,Instant checkedAt) {}
    private final NamedParameterJdbcTemplate db;
    private final LiveIdentity identity;
    private final LocalAudit audit;
    private final it.cnr.ilc.lexoauth.security.AuthMetrics metrics;
    public AuthorizationService(NamedParameterJdbcTemplate db,LiveIdentity identity,LocalAudit audit,it.cnr.ilc.lexoauth.security.AuthMetrics metrics) { this.db=db; this.identity=identity; this.audit=audit;this.metrics=metrics; }
    private List<Map<String,Object>> roots(LiveIdentity.Principal p,List<String> uris) {
        return db.queryForList("SELECT c.uri,c.active,EXISTS(SELECT 1 FROM user_resources g WHERE g.user_id=:user AND g.resource_uri=c.uri) AS assigned "
                + "FROM resource_catalog c WHERE c.uri IN (:uris)",Map.of("user",p.user().id(),"uris",uris));
    }
    @Transactional(isolation=Isolation.REPEATABLE_READ)
    public Decision check(LiveIdentity.Principal original,Check request,String requestId) {
        var p=identity.current(original.claims());
        if(request.operation()==null) throw new ApiException(400,"INVALID_REQUEST");
        boolean administrative=request.operation()==Operation.ROOT_MANAGE || request.operation()==Operation.ADMIN_ONLY;
        List<String> uris=Validation.uris(request.resourceUris(),administrative?0:1,administrative?0:100);
        String reason="ALLOWED";
        if(!p.user().role().allows(request.operation().name())) reason="ROLE_FORBIDDEN";
        else if(!administrative) {
            var found=roots(p,uris);
            if(found.size()!=uris.size()) reason="RESOURCE_NOT_REGISTERED";
            else if(found.stream().anyMatch(r->!Boolean.TRUE.equals(r.get("active")))) reason="RESOURCE_INACTIVE";
            else if(p.user().role()!=Role.ADMINISTRATOR && found.stream().anyMatch(r->!Boolean.TRUE.equals(r.get("assigned")))) reason="MISSING_RESOURCE_PERMISSION";
        }
        boolean allowed="ALLOWED".equals(reason);
        if(!allowed) { audit.security(p.user().id(),"AUTHZ_DENIED",null,null,requestId,reason);metrics.committed("auth_authorization_denied"); }
        return new Decision(allowed,reason,p.user().id(),p.user().username(),p.user().role(),p.user().authzVersion(),Instant.now());
    }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public List<String> filter(LiveIdentity.Principal original,List<String> requested) {
        var p=identity.current(original.claims()); List<String> uris=Validation.uris(requested,1,1000);
        Set<String> allowed=new HashSet<>();
        for(var row:roots(p,uris)) if(Boolean.TRUE.equals(row.get("active")) && (p.user().role()==Role.ADMINISTRATOR || Boolean.TRUE.equals(row.get("assigned")))) allowed.add((String)row.get("uri"));
        return uris.stream().filter(allowed::contains).toList();
    }
}
