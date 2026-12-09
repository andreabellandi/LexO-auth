package it.cnr.ilc.lexoauth.resource;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.audit.LocalAudit;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CatalogService {
    public enum Kind { LEXICON, DICTIONARY, TEXT, CORPUS, WORDNET }
    public record Root(String uri,Kind kind,String label) {}
    private final JdbcTemplate db;
    private final LocalAudit audit;
    private final CatalogClock clock;
    public CatalogService(JdbcTemplate db,LocalAudit audit,CatalogClock clock) { this.db=db; this.audit=audit; this.clock=clock; }
    @Transactional public Map<String,Integer> upsert(List<Root> roots,String requestId) {
        if(roots==null || roots.isEmpty() || roots.size()>1000 || roots.stream().anyMatch(Objects::isNull)) throw new ApiException(400,"INVALID_RESOURCE_SET");
        Validation.uris(roots.stream().map(Root::uri).toList(),1,1000);
        clock.lock(); long revision=clock.next();
        for(Root root:roots) {
            if(root.kind()==null || (root.label()!=null && root.label().length()>1000)) throw new ApiException(400,"INVALID_RESOURCE_SET");
            db.update("INSERT INTO resource_catalog(uri,kind,label,catalog_revision) VALUES(?,?,?,?) ON CONFLICT(uri) DO UPDATE SET kind=excluded.kind,label=excluded.label,active=true,updated_at=now(),last_verified_at=now(),catalog_revision=excluded.catalog_revision",
                    root.uri(),root.kind().name(),root.label(),revision);
        }
        audit.record(null,null,"ROOT_CATALOG_CHANGED",null,requestId,Map.of("operation","UPSERT","count",roots.size()));
        return Map.of("upserted",roots.size());
    }
    @Transactional public Map<String,Integer> deactivate(List<String> uris,String requestId) {
        Validation.uris(uris,1,1000); clock.lock(); long revision=clock.next(); int count=0;
        for(String uri:uris) count+=db.update("UPDATE resource_catalog SET active=false,updated_at=now(),catalog_revision=? WHERE uri=? AND active",revision,uri);
        if(count>0) audit.record(null,null,"ROOT_CATALOG_CHANGED",null,requestId,Map.of("operation","DEACTIVATE","count",count));
        return Map.of("deactivated",count);
    }
}
