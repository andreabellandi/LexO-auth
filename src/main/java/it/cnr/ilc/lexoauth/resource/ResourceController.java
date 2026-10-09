package it.cnr.ilc.lexoauth.resource;

import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import it.cnr.ilc.lexoauth.user.Role;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class ResourceController {
    private final JdbcTemplate db;
    public ResourceController(JdbcTemplate db) { this.db=db; }
    @GetMapping("/api/v1/resources") public Map<String,Object> resources(@RequestAttribute("principal") LiveIdentity.Principal p,
            @RequestParam(defaultValue="0") int page,@RequestParam(defaultValue="20") int size) {
        if(page<0 || size<1 || size>100 || page>1000000) throw new ApiException(400,"INVALID_REQUEST");
        String where=" WHERE c.active AND (? OR EXISTS(SELECT 1 FROM user_resources g WHERE g.user_id=? AND g.resource_uri=c.uri))";
        boolean admin=p.user().role()==Role.ADMINISTRATOR;
        return Map.of("items",db.queryForList("SELECT c.uri,c.kind,c.label,c.active FROM resource_catalog c"+where+" ORDER BY c.uri LIMIT ? OFFSET ?",admin,p.user().id(),size,(long)page*size),
                "page",page,"size",size,"total",db.queryForObject("SELECT count(*) FROM resource_catalog c"+where,Long.class,admin,p.user().id()));
    }
}
