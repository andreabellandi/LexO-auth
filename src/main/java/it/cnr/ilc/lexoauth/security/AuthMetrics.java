package it.cnr.ilc.lexoauth.security;

import io.micrometer.core.instrument.*;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.*;

/** Fixed metric names only; no usernames, IPs, tokens or resource labels. */
@Component
public class AuthMetrics {
    private final MeterRegistry meters;
    public AuthMetrics(MeterRegistry meters,JdbcTemplate db,AuthProperties properties) {
        this.meters=meters;
        for(String name:new String[]{"auth_login_success","auth_login_failure","auth_introspection","auth_authorization_denied","auth_revocation"}) meters.counter(name);
        Gauge.builder("auth_active_sessions",db,d->count(d,"SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.state='ACTIVE' AND NOT u.must_change_password AND s.revoked_at IS NULL AND s.absolute_expires_at>now() AND s.last_refresh_at>now()-(? * interval '1 second')",properties.refreshIdleTtlSeconds())).register(meters);
        Gauge.builder("auth_online_users",db,d->count(d,"SELECT count(DISTINCT u.id) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.state='ACTIVE' AND NOT u.must_change_password AND s.revoked_at IS NULL AND s.absolute_expires_at>now() AND s.last_refresh_at>now()-(? * interval '1 second') AND s.last_seen_at>now()-(? * interval '1 second')",properties.refreshIdleTtlSeconds(),properties.presenceOnlineWindowSeconds())).register(meters);
    }
    private static double count(JdbcTemplate db,String sql,Object... parameters) {
        try { return db.queryForObject(sql,Long.class,parameters); }
        catch(DataAccessException ex) { return Double.NaN; }
    }
    public void committed(String name) {
        if(TransactionSynchronizationManager.isSynchronizationActive()) TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override public void afterCommit() { meters.counter(name).increment(); }
        });
        else meters.counter(name).increment();
    }
    public void introspection() { meters.counter("auth_introspection").increment(); }
}
