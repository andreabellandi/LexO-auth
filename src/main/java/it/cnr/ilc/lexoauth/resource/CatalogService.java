package it.cnr.ilc.lexoauth.resource;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.audit.LocalAudit;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CatalogService {
    public enum Kind { LEXICON, DICTIONARY }
    public record Root(String uri,Kind kind,String label) {}
    private final JdbcTemplate db;
    private final LocalAudit audit;
    public CatalogService(JdbcTemplate db,LocalAudit audit) { this.db=db; this.audit=audit; }
    @Transactional public Map<String,Integer> upsert(List<Root> roots,String requestId) {
        if(roots==null || roots.isEmpty() || roots.size()>1000) throw new ApiException(400,"INVALID_RESOURCE_SET");
        Validation.uris(roots.stream().map(Root::uri).toList(),1,1000);
        db.execute("SELECT pg_advisory_xact_lock(76001002)");
        for(Root root:roots) {
            if(root.kind()==null || (root.label()!=null && root.label().length()>1000)) throw new ApiException(400,"INVALID_RESOURCE_SET");
            db.update("INSERT INTO resource_catalog(uri,kind,label) VALUES(?,?,?) ON CONFLICT(uri) DO UPDATE SET kind=excluded.kind,label=excluded.label,active=true,updated_at=now(),last_verified_at=now()",
                    root.uri(),root.kind().name(),root.label());
        }
        audit.record(null,null,"ROOT_CATALOG_CHANGED",null,requestId,Map.of("operation","UPSERT","count",roots.size()));
        return Map.of("upserted",roots.size());
    }
    @Transactional public Map<String,Integer> deactivate(List<String> uris,String requestId) {
        Validation.uris(uris,1,1000); db.execute("SELECT pg_advisory_xact_lock(76001002)"); int count=0;
        for(String uri:uris) count+=db.update("UPDATE resource_catalog SET active=false,updated_at=now() WHERE uri=? AND active",uri);
        if(count>0) audit.record(null,null,"ROOT_CATALOG_CHANGED",null,requestId,Map.of("operation","DEACTIVATE","count",count));
        return Map.of("deactivated",count);
    }
}
