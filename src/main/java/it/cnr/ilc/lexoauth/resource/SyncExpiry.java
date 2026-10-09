package it.cnr.ilc.lexoauth.resource;

import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.config.OperationsProperties;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class SyncExpiry {
    private final JdbcTemplate db;
    private final CatalogClock clock;
    private final OperationsProperties properties;
    private final LocalAudit audit;
    public SyncExpiry(JdbcTemplate db,CatalogClock clock,OperationsProperties properties,LocalAudit audit) {
        this.db=db; this.clock=clock; this.properties=properties; this.audit=audit;
    }
    @Scheduled(fixedDelayString="${lexo.operations.sync-cleanup-ms:60000}",initialDelayString="${lexo.operations.sync-cleanup-ms:60000}")
    @Transactional public void expire() {
        clock.lock();
        int count=db.update("UPDATE resource_sync_runs SET status='ABORTED',completed_at=now() WHERE status='OPEN' AND started_at<now()-(? * interval '1 second')",properties.syncTimeoutSeconds());
        if(count>0) audit.record(null,null,"ROOT_CATALOG_CHANGED",null,"sync-expiry",Map.of("operation","SYNC_ABORTED","count",count));
    }
}
