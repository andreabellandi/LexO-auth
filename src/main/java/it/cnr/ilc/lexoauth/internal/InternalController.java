package it.cnr.ilc.lexoauth.internal;

import it.cnr.ilc.lexoauth.authorization.AuthorizationService;
import it.cnr.ilc.lexoauth.common.RequestIds;
import it.cnr.ilc.lexoauth.resource.CatalogService;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/internal")
public class InternalController {
    public record Roots(List<CatalogService.Root> resources) {}
    public record Uris(List<String> uris) {}
    public record Filter(List<String> resourceUris) {}
    private final CatalogService catalog;
    private final AuthorizationService authorization;
    private final LiveIdentity identity;
    public InternalController(CatalogService catalog,AuthorizationService authorization,LiveIdentity identity) {
        this.catalog=catalog; this.authorization=authorization; this.identity=identity;
    }
    @PostMapping("/resources/upsert") public Map<String,Integer> upsert(@RequestBody Roots body,HttpServletRequest req) {
        return catalog.upsert(body.resources(),RequestIds.get(req));
    }
    @PostMapping("/resources/deactivate") public Map<String,Integer> deactivate(@RequestBody Uris body,HttpServletRequest req) {
        return catalog.deactivate(body.uris(),RequestIds.get(req));
    }
    @PostMapping("/authorization/check") public AuthorizationService.Decision check(@RequestAttribute("principal") LiveIdentity.Principal p,
            @RequestBody AuthorizationService.Check body,HttpServletRequest req) { return authorization.check(p,body,RequestIds.get(req)); }
    @PostMapping("/authorization/filter") public Map<String,List<String>> filter(@RequestAttribute("principal") LiveIdentity.Principal p,@RequestBody Filter body) {
        return Map.of("allowedUris",authorization.filter(p,body.resourceUris()));
    }
    @PostMapping("/tokens/introspect") public Map<String,Object> introspect(@RequestAttribute("principal") LiveIdentity.Principal original) {
        var p=identity.current(original.claims());
        return Map.of("active",true,"userId",p.user().id(),"username",p.user().username(),"role",p.user().role(),
                "sessionId",p.claims().sid(),"jti",p.claims().jti(),"authzVersion",p.user().authzVersion(),"expiresAt",p.claims().expiresAt());
    }
}
