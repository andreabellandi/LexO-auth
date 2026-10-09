package it.cnr.ilc.lexoauth.internal;

import it.cnr.ilc.lexoauth.authorization.AuthorizationService;
import it.cnr.ilc.lexoauth.common.RequestIds;
import it.cnr.ilc.lexoauth.resource.CatalogService;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import java.time.Instant;
import it.cnr.ilc.lexoauth.resource.CatalogSyncService;
import it.cnr.ilc.lexoauth.audit.AuditIngestion;
import it.cnr.ilc.lexoauth.session.SessionAdministration;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/internal")
public class InternalController {
    public record Roots(List<CatalogService.Root> resources) {}
    public record Uris(List<String> uris) {}
    public record Filter(List<String> resourceUris) {}
    public record Sync(UUID syncId) {}
    public record SyncBatch(UUID syncId,List<CatalogService.Root> resources) {}
    private final CatalogService catalog;
    private final AuthorizationService authorization;
    private final LiveIdentity identity;
    private final CatalogSyncService sync;
    private final AuditIngestion ingestion;
    private final SessionAdministration sessions;
    public InternalController(CatalogService catalog,AuthorizationService authorization,LiveIdentity identity,
                              CatalogSyncService sync,AuditIngestion ingestion,SessionAdministration sessions) {
        this.catalog=catalog; this.authorization=authorization; this.identity=identity;
        this.sync=sync;this.ingestion=ingestion;this.sessions=sessions;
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
    @GetMapping("/tokens/revoked") public SessionAdministration.RevokedPage revoked(@RequestParam(required=false) Instant since,
            @RequestParam(required=false) String cursor,@RequestParam(defaultValue="100") int limit) { return sessions.revoked(since,cursor,limit); }
    @PostMapping("/resources/sync/start") @ResponseStatus(org.springframework.http.HttpStatus.CREATED)
    public CatalogSyncService.SyncResult start(@RequestBody Sync body) { return sync.start(body.syncId()); }
    @PostMapping("/resources/sync/batch") public CatalogSyncService.SyncResult batch(@RequestBody SyncBatch body) { return sync.batch(body.syncId(),body.resources()); }
    @PostMapping("/resources/sync/complete") public CatalogSyncService.SyncResult complete(@RequestBody Sync body,HttpServletRequest req) { return sync.complete(body.syncId(),RequestIds.get(req)); }
    @PostMapping("/audit-events") public AuditIngestion.Receipt ingest(@RequestBody AuditIngestion.Batch body,HttpServletRequest req) { return ingestion.ingest(body,RequestIds.get(req)); }
}
