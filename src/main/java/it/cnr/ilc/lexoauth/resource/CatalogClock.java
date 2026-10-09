package it.cnr.ilc.lexoauth.resource;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/** The transaction lock is shared by incremental updates, sync and expiry. */
@Component
public class CatalogClock {
    private final JdbcTemplate db;
    public CatalogClock(JdbcTemplate db) { this.db=db; }
    public void lock() { db.execute("SELECT pg_advisory_xact_lock(76001002)"); }
    public long current() { return db.queryForObject("SELECT revision FROM catalog_revision WHERE id=1",Long.class); }
    public long next() { return db.queryForObject("UPDATE catalog_revision SET revision=revision+1 WHERE id=1 RETURNING revision",Long.class); }
}
