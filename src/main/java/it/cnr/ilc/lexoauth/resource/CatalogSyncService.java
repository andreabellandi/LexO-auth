package it.cnr.ilc.lexoauth.resource;

import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.common.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class CatalogSyncService {
    public record SyncResult(UUID syncId,String status,int upserted,int deactivated) {}
    private final JdbcTemplate db;
    private final CatalogClock clock;
    private final SyncExpiry expiry;
    private final LocalAudit audit;
    private final TransactionTemplate tx;
    public CatalogSyncService(JdbcTemplate db,CatalogClock clock,SyncExpiry expiry,LocalAudit audit,PlatformTransactionManager manager) {
        this.db=db; this.clock=clock; this.expiry=expiry; this.audit=audit; tx=new TransactionTemplate(manager);
    }
    private Map<String,Object> run(UUID id) {
        if(id==null) throw new ApiException(400,"INVALID_REQUEST");
        var rows=db.queryForList("SELECT * FROM resource_sync_runs WHERE sync_id=? FOR UPDATE",id);
        if(rows.isEmpty()) throw new ApiException(404,"RESOURCE_SYNC_NOT_FOUND");
        var run=rows.getFirst(); if("ABORTED".equals(run.get("status"))) throw new ApiException(409,"RESOURCE_SYNC_ABORTED");
        return run;
    }
    public SyncResult start(UUID id) {
        if(id==null) throw new ApiException(400,"INVALID_REQUEST"); expiry.expire();
        return tx.execute(status->{
            clock.lock(); var existing=db.queryForList("SELECT status FROM resource_sync_runs WHERE sync_id=?",id);
            if(!existing.isEmpty()) return new SyncResult(id,(String)run(id).get("status"),0,0);
            if(db.queryForObject("SELECT count(*) FROM resource_sync_runs WHERE status='OPEN'",Integer.class)>0)
                throw new ApiException(409,"RESOURCE_SYNC_IN_PROGRESS");
            db.update("INSERT INTO resource_sync_runs(sync_id,status,base_revision) VALUES(?,'OPEN',?)",id,clock.current());
            return new SyncResult(id,"OPEN",0,0);
        });
    }
    public SyncResult batch(UUID id,List<CatalogService.Root> roots) {
        if(roots==null || roots.isEmpty() || roots.size()>1000 || roots.stream().anyMatch(Objects::isNull)) throw new ApiException(400,"INVALID_RESOURCE_SET");
        Validation.uris(roots.stream().map(CatalogService.Root::uri).toList(),1,1000);
        for(var root:roots) if(root.kind()==null || (root.label()!=null && root.label().length()>1000)) throw new ApiException(400,"INVALID_RESOURCE_SET");
        expiry.expire();
        return tx.execute(status->{
            clock.lock(); var run=run(id);
            if(!"OPEN".equals(run.get("status"))) throw new ApiException(409,"RESOURCE_SYNC_CLOSED");
            int added=0;
            for(var root:roots) {
                int count=db.update("INSERT INTO resource_sync_items(sync_id,uri,kind,label) VALUES(?,?,?,?) ON CONFLICT DO NOTHING",id,root.uri(),root.kind().name(),root.label());
                if(count==0) {
                    var item=db.queryForMap("SELECT kind,label FROM resource_sync_items WHERE sync_id=? AND uri=?",id,root.uri());
                    if(!root.kind().name().equals(item.get("kind")) || !Objects.equals(root.label(),item.get("label"))) throw new ApiException(409,"RESOURCE_SYNC_CONFLICT");
                }
                added+=count;
            }
            return new SyncResult(id,"OPEN",added,0);
        });
    }
    public SyncResult complete(UUID id,String requestId) {
        expiry.expire();
        return tx.execute(status->{
            clock.lock(); var run=run(id);
            if("COMPLETED".equals(run.get("status"))) return new SyncResult(id,"COMPLETED",0,0);
            long base=((Number)run.get("base_revision")).longValue(),revision=clock.next();
            int updated=db.update("INSERT INTO resource_catalog(uri,kind,label,catalog_revision) SELECT uri,kind,label,? FROM resource_sync_items WHERE sync_id=? "
                    + "ON CONFLICT(uri) DO UPDATE SET kind=excluded.kind,label=excluded.label,active=true,last_verified_at=now(),updated_at=now(),catalog_revision=excluded.catalog_revision "
                    + "WHERE resource_catalog.catalog_revision<=?",revision,id,base);
            int removed=db.update("UPDATE resource_catalog c SET active=false,updated_at=now(),catalog_revision=? WHERE c.active AND c.catalog_revision<=? "
                    + "AND NOT EXISTS(SELECT 1 FROM resource_sync_items i WHERE i.sync_id=? AND i.uri=c.uri)",revision,base,id);
            db.update("UPDATE resource_sync_runs SET status='COMPLETED',completed_at=now() WHERE sync_id=?",id);
            audit.record(null,null,"ROOT_CATALOG_CHANGED",null,requestId,Map.of("operation","SYNC_COMPLETED","syncId",id.toString(),"upserted",updated,"deactivated",removed));
            return new SyncResult(id,"COMPLETED",updated,removed);
        });
    }
}
