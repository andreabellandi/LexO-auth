package it.cnr.ilc.lexoauth.security;

import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.common.RateLimitException;
import it.cnr.ilc.lexoauth.config.SecurityProperties;
import java.sql.Timestamp;
import java.time.*;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.*;
import org.springframework.transaction.support.TransactionTemplate;

/** PostgreSQL row locks serialize counters across processes; never trusts proxy headers. */
@Component
public class PersistentLimits {
    public record LoginBucket(String principal,String ip,int limit,boolean pair) {}
    public record LoginWindow(List<LoginBucket> buckets,Instant now,long retryAfter) {}
    private static final String AGGREGATE="0".repeat(64);
    private final JdbcTemplate db;
    private final Secrets secrets;
    private final SecurityProperties settings;
    private final it.cnr.ilc.lexoauth.config.InstallationProperties installation;
    private final LocalAudit audit;
    private final TransactionTemplate independent;
    public PersistentLimits(JdbcTemplate db,Secrets secrets,SecurityProperties settings,LocalAudit audit,
                            PlatformTransactionManager transactions,it.cnr.ilc.lexoauth.config.InstallationProperties installation) {
        this.db=db;this.secrets=secrets;this.settings=settings;this.audit=audit;
        this.installation=installation;
        independent=new TransactionTemplate(transactions);
        independent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }
    /** Caller must hold these locks until successful login/failure has committed. */
    public LoginWindow loginWindow(String name,String ip) {
        String pk=secrets.pseudonym("login",name),ik=secrets.pseudonym("ip",ip);
        var buckets=new ArrayList<>(List.of(new LoginBucket(pk,ik,settings.loginLimit(),true),
                new LoginBucket(pk,AGGREGATE,settings.loginPrincipalLimit(),false),
                new LoginBucket(AGGREGATE,ik,settings.loginIpLimit(),false)));
        buckets.sort(Comparator.comparing(LoginBucket::principal).thenComparing(LoginBucket::ip));
        for(var b:buckets) {
            db.update("INSERT INTO login_attempts(principal_key,ip_key,window_started_at,failed_count) VALUES(?,?,clock_timestamp(),0) ON CONFLICT DO NOTHING",b.principal(),b.ip());
            db.queryForMap("SELECT failed_count FROM login_attempts WHERE principal_key=? AND ip_key=? FOR UPDATE",b.principal(),b.ip());
        }
        Instant now=db.queryForObject("SELECT clock_timestamp()",Timestamp.class).toInstant();long retry=0;
        for(var b:buckets) {
            var row=db.queryForMap("SELECT window_started_at,blocked_until FROM login_attempts WHERE principal_key=? AND ip_key=?",b.principal(),b.ip());
            Timestamp blocked=(Timestamp)row.get("blocked_until");
            if(blocked!=null && blocked.toInstant().isAfter(now)) retry=Math.max(retry,seconds(now,blocked.toInstant()));
            else if(!((Timestamp)row.get("window_started_at")).toInstant().plusSeconds(settings.loginWindowSeconds()).isAfter(now))
                db.update("UPDATE login_attempts SET failed_count=0,window_started_at=?,blocked_until=NULL WHERE principal_key=? AND ip_key=?",Timestamp.from(now),b.principal(),b.ip());
        }
        return new LoginWindow(buckets,now,retry);
    }
    public void loginFailure(LoginWindow window) {
        for(var b:window.buckets()) {
            int count=db.queryForObject("UPDATE login_attempts SET failed_count=failed_count+1 WHERE principal_key=? AND ip_key=? RETURNING failed_count",Integer.class,b.principal(),b.ip());
            long delay=count>=b.limit()?settings.loginBlockSeconds():b.pair() && count>=3?
                    Math.min(30L,settings.loginBackoffSeconds()*(1L<<Math.min(count-3,20))):0;
            db.update("UPDATE login_attempts SET blocked_until=? WHERE principal_key=? AND ip_key=?",delay==0?null:Timestamp.from(window.now().plusSeconds(delay)),b.principal(),b.ip());
        }
    }
    public void loginSuccess(LoginWindow window) {
        // Success does not erase IP abuse against other accounts.
        for(var b:window.buckets()) if(!b.principal().equals(AGGREGATE))
            db.update("DELETE FROM login_attempts WHERE principal_key=? AND ip_key=?",b.principal(),b.ip());
    }
    public void consume(String scope,String subject,String ip,UUID actor,String requestId) {
        int limit,window;
        switch(scope) {
            case "refresh" -> { limit=settings.refreshLimit();window=settings.refreshWindowSeconds(); }
            case "password" -> { limit=settings.passwordLimit();window=settings.passwordWindowSeconds(); }
            case "admin" -> { limit=settings.adminLimit();window=settings.adminWindowSeconds(); }
            case "installation" -> { limit=installation.attemptLimit();window=installation.attemptWindowSeconds(); }
            default -> throw new IllegalArgumentException("Unknown rate limit scope");
        }
        var keys=new TreeSet<String>();keys.add(secrets.pseudonym("rate-ip",ip));
        if(subject!=null) keys.add(secrets.pseudonym("rate-subject",subject));
        long retry=independent.execute(status->{
            for(String key:keys) {
                db.update("INSERT INTO request_limits(scope,subject_key,window_started_at,request_count) VALUES(?,?,clock_timestamp(),0) ON CONFLICT DO NOTHING",scope,key);
                db.queryForMap("SELECT request_count FROM request_limits WHERE scope=? AND subject_key=? FOR UPDATE",scope,key);
            }
            Instant now=db.queryForObject("SELECT clock_timestamp()",Timestamp.class).toInstant();long wait=0;
            for(String key:keys) {
                var row=db.queryForMap("SELECT window_started_at,request_count FROM request_limits WHERE scope=? AND subject_key=?",scope,key);
                Instant end=((Timestamp)row.get("window_started_at")).toInstant().plusSeconds(window);
                if(!end.isAfter(now)) db.update("UPDATE request_limits SET window_started_at=?,request_count=0 WHERE scope=? AND subject_key=?",Timestamp.from(now),scope,key);
                else if(((Number)row.get("request_count")).intValue()>=limit) wait=Math.max(wait,seconds(now,end));
            }
            if(wait==0) for(String key:keys) db.update("UPDATE request_limits SET request_count=request_count+1 WHERE scope=? AND subject_key=?",scope,key);
            else audit.security(actor,"RATE_LIMITED",subject==null?null:secrets.pseudonym("rate-subject",subject),secrets.pseudonym("rate-ip",ip),requestId,"RATE_LIMITED");
            return wait;
        });
        if(retry>0) throw new RateLimitException(retry);
    }
    private static long seconds(Instant from,Instant to) { return Math.max(1,(Duration.between(from,to).toMillis()+999)/1000); }
}
