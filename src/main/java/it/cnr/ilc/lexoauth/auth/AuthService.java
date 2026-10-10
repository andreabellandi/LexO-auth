package it.cnr.ilc.lexoauth.auth;

import it.cnr.ilc.lexoauth.audit.LocalAudit;
import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.config.AuthProperties;
import it.cnr.ilc.lexoauth.security.Secrets;
import it.cnr.ilc.lexoauth.session.*;
import it.cnr.ilc.lexoauth.user.*;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.PlatformTransactionManager;

@Service
public class AuthService {
    public record LoginResult(String accessToken,String passwordChangeToken,long expiresIn,
                              UserView user,String refresh,UUID sessionId,ApiException failure) {}
    private final JdbcTemplate db;
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final TokenCodec tokens;
    private final Revocations revocations;
    private final LocalAudit audit;
    private final Secrets secrets;
    private final AuthProperties properties;
    private final TransactionTemplate tx;
    private final it.cnr.ilc.lexoauth.security.PersistentLimits limits;
    private final it.cnr.ilc.lexoauth.security.AuthMetrics metrics;
    private final String dummyHash;
    public AuthService(JdbcTemplate db,UserRepository users,PasswordEncoder passwords,TokenCodec tokens,
                       Revocations revocations,LocalAudit audit,Secrets secrets,AuthProperties properties,
                       PlatformTransactionManager transactions,it.cnr.ilc.lexoauth.security.PersistentLimits limits,
                       it.cnr.ilc.lexoauth.security.AuthMetrics metrics) {
        this.db=db; this.users=users; this.passwords=passwords; this.tokens=tokens; this.revocations=revocations;
        this.audit=audit; this.secrets=secrets; this.properties=properties; this.tx=new TransactionTemplate(transactions);
        this.limits=limits;this.metrics=metrics;
        dummyHash=passwords.encode(Secrets.randomToken());
    }
    private LoginResult failure(int status,String code) { return new LoginResult(null,null,0,null,null,null,new ApiException(status,code)); }
    public LoginResult login(String name,String password,String ip,String requestId) {
        // Invalid syntax is still indistinguishable from an unknown credential.
        String canonical=name==null?"":name.toLowerCase(Locale.ROOT);
        String pk=secrets.pseudonym("login",canonical), ik=secrets.pseudonym("ip",ip);
        LoginResult result=tx.execute(status->{
            var attempt=limits.loginWindow(canonical,ip);
            Instant now=Instant.now();
            if(attempt.retryAfter()>0) {
                audit.security(null,"RATE_LIMITED",pk,ik,requestId,"RATE_LIMITED");
                return new LoginResult(null,null,0,null,null,null,new RateLimitException(attempt.retryAfter()));
            }
            Optional<User> found=users.byUsername(canonical);
            boolean matches=passwords.matches(password==null?"":password,found.map(User::passwordHash).orElse(dummyHash));
            if(found.isEmpty() || !matches || !"ACTIVE".equals(found.get().state())) {
                limits.loginFailure(attempt);
                audit.security(null,"LOGIN_FAILURE",pk,ik,requestId,"INVALID_CREDENTIALS");
                metrics.committed("auth_login_failure");
                return failure(401,"INVALID_CREDENTIALS");
            }
            User user=users.get(found.get().id(),true);
            // Re-read under lock so concurrent reset/disable cannot issue a new ordinary token.
            if(!"ACTIVE".equals(user.state()) || !passwords.matches(password,user.passwordHash())) {
                limits.loginFailure(attempt);audit.security(null,"LOGIN_FAILURE",pk,ik,requestId,"INVALID_CREDENTIALS");
                metrics.committed("auth_login_failure");return failure(401,"INVALID_CREDENTIALS");
            }
            limits.loginSuccess(attempt);
            db.update("UPDATE users SET last_login_at=now() WHERE id=?",user.id());
            audit.securityOutcome(user.id(),"LOGIN_SUCCESS",pk,ik,requestId,"ALLOWED","SUCCESS");
            metrics.committed("auth_login_success");
            UUID sid=UUID.randomUUID();
            if(user.mustChangePassword()) {
                var issued=tokens.issue(user.id(),sid,true);
                db.update("INSERT INTO password_change_challenges(jti,user_id,session_id,issued_at,expires_at) VALUES(?,?,?,?,?)",
                        issued.jti(),user.id(),sid,Timestamp.from(issued.issuedAt()),Timestamp.from(issued.expiresAt()));
                return new LoginResult(null,issued.token(),300,null,null,sid,null);
            }
            db.update("INSERT INTO sessions(id,user_id,absolute_expires_at) VALUES(?,?,?)",sid,user.id(),Timestamp.from(now.plusSeconds(properties.refreshAbsoluteTtlSeconds())));
            audit.record(user,sid,"LOGIN",user.id(),requestId,Map.of());
            return issue(user,sid,UUID.randomUUID(),now.plusSeconds(properties.refreshAbsoluteTtlSeconds()));
        });
        if(result.failure()!=null) throw result.failure(); return result;
    }
    private LoginResult issue(User user,UUID sid,UUID family,Instant absolute) {
        String refresh=Secrets.randomToken(); UUID refreshId=UUID.randomUUID(); Instant now=Instant.now();
        Instant expiry=now.plusSeconds(properties.refreshIdleTtlSeconds()); if(expiry.isAfter(absolute)) expiry=absolute;
        db.update("INSERT INTO refresh_tokens(id,family_id,session_id,token_hash,expires_at) VALUES(?,?,?,?,?)",
                refreshId,family,sid,Secrets.hash(refresh),Timestamp.from(expiry));
        var issued=tokens.issue(user.id(),sid,false);
        db.update("INSERT INTO access_tokens(jti,session_id,issued_at,expires_at) VALUES(?,?,?,?)",issued.jti(),sid,
                Timestamp.from(issued.issuedAt()),Timestamp.from(issued.expiresAt()));
        return new LoginResult(issued.token(),null,properties.accessTtlSeconds(),UserView.of(user,users.resources(user.id(),true)),refresh,sid,null);
    }
    public UUID refreshSession(String raw) {
        if(raw==null || raw.length()>256) return null;
        return db.query("SELECT session_id FROM refresh_tokens WHERE token_hash=?",(rs,n)->rs.getObject(1,UUID.class),Secrets.hash(raw))
                .stream().findFirst().orElse(null);
    }
    public UUID issuedSession(TokenCodec.Claims claims) {
        return db.query("SELECT a.session_id FROM access_tokens a JOIN sessions s ON s.id=a.session_id WHERE a.jti=? AND s.id=? AND s.user_id=?",
                (rs,n)->rs.getObject(1,UUID.class),claims.jti(),claims.sid(),claims.userId()).stream().findFirst().orElse(null);
    }
    public LoginResult refresh(String raw,String requestId) {
        return refresh(raw,requestId,null);
    }
    public LoginResult refresh(String raw,String requestId,String ip) {
        if(raw==null || raw.length()>256) {
            if(ip!=null) limits.consume("refresh",null,ip,null,requestId);
            throw new ApiException(401,"INVALID_TOKEN");
        }
        LoginResult result=tx.execute(status->{
            var lookup=db.queryForList("SELECT r.id,r.session_id,s.user_id FROM refresh_tokens r JOIN sessions s ON s.id=r.session_id WHERE r.token_hash=?",Secrets.hash(raw));
            if(lookup.isEmpty()) {
                if(ip!=null) limits.consume("refresh",null,ip,null,requestId);
                return failure(401,"INVALID_TOKEN");
            }
            User user=users.get((UUID)lookup.getFirst().get("user_id"),true);
            UUID sid=(UUID)lookup.getFirst().get("session_id");
            var sessionRows=db.queryForList("SELECT * FROM sessions WHERE id=? FOR UPDATE",sid);
            if(sessionRows.isEmpty()) return failure(401,"INVALID_TOKEN");
            var refreshRows=db.queryForList("SELECT * FROM refresh_tokens WHERE token_hash=? FOR UPDATE",Secrets.hash(raw));
            if(refreshRows.isEmpty()) return failure(401,"INVALID_TOKEN");
            var session=sessionRows.getFirst();
            var refresh=refreshRows.getFirst();
            if(refresh.get("used_at")!=null) {
                revocations.session(sid,"refresh_reuse");
                audit.security(user.id(),"TOKEN_REPLAY",null,null,requestId,"REFRESH_TOKEN_REUSE");
                return failure(401,"REFRESH_TOKEN_REUSE"); // Commit the revocation before returning 401.
            }
            // Replay revocation takes precedence over throttling; quota commits independently.
            if(ip!=null) limits.consume("refresh",sid.toString(),ip,null,requestId);
            Instant now=Instant.now(); Instant absolute=((Timestamp)session.get("absolute_expires_at")).toInstant();
            if(!"ACTIVE".equals(user.state()) || user.mustChangePassword() || session.get("revoked_at")!=null || refresh.get("revoked_at")!=null
                    || !absolute.isAfter(now) || !((Timestamp)refresh.get("expires_at")).toInstant().isAfter(now)
                    || !((Timestamp)session.get("last_refresh_at")).toInstant().plusSeconds(properties.refreshIdleTtlSeconds()).isAfter(now))
                return failure(401,"SESSION_REVOKED");
            var issued=issue(user,sid,(UUID)refresh.get("family_id"),absolute);
            UUID replacement=db.queryForObject("SELECT id FROM refresh_tokens WHERE token_hash=?",UUID.class,Secrets.hash(issued.refresh()));
            db.update("UPDATE refresh_tokens SET used_at=now(),replaced_by=? WHERE id=?",replacement,refresh.get("id"));
            db.update("UPDATE sessions SET last_refresh_at=now() WHERE id=?",sid);
            return issued;
        });
        if(result.failure()!=null) throw result.failure(); return result;
    }
    public void logout(UUID sid,String requestId) {
        if(sid==null) return;
        tx.executeWithoutResult(status->{
            var userIds=db.queryForList("SELECT user_id FROM sessions WHERE id=?",UUID.class,sid);
            if(userIds.isEmpty()) return;
            UUID userId=userIds.getFirst();
            User user=users.get(userId,true);
            var states=db.queryForList("SELECT revoked_at IS NULL FROM sessions WHERE id=? FOR UPDATE",Boolean.class,sid);
            if(states.isEmpty()) return;
            boolean active=states.getFirst();
            revocations.session(sid,"logout");
            if(active) audit.record(user,sid,"LOGOUT",user.id(),requestId,Map.of());
        });
    }
    public void logoutAll(LiveIdentity.Principal principal,String requestId) {
        tx.executeWithoutResult(status->{
            User user=users.get(principal.user().id(),true); revocations.all(user.id(),"logout_all");
            audit.record(user,principal.claims().sid(),"LOGOUT_ALL",user.id(),requestId,Map.of());
        });
    }
    public void changePassword(LiveIdentity.Principal principal,String current,String next,String requestId) {
        Validation.password(next);
        tx.executeWithoutResult(status->{
            User user=users.get(principal.user().id(),true);
            if(!"ACTIVE".equals(user.state())) throw new ApiException(401,"SESSION_REVOKED");
            if(principal.claims().setup()) {
                int used=db.update("UPDATE password_change_challenges SET used_at=now() WHERE jti=? AND user_id=? AND session_id=? AND used_at IS NULL AND expires_at>now()",
                        principal.claims().jti(),user.id(),principal.claims().sid());
                if(used!=1 || !user.mustChangePassword()) throw new ApiException(401,"INVALID_TOKEN");
            } else if(current==null || !passwords.matches(current,user.passwordHash())) throw new ApiException(401,"INVALID_CREDENTIALS");
            if(passwords.matches(next,user.passwordHash())) throw new ApiException(422,"INVALID_PASSWORD");
            db.update("UPDATE users SET password_hash=?,must_change_password=false,row_version=row_version+1,updated_at=now() WHERE id=?",passwords.encode(next),user.id());
            revocations.all(user.id(),"password_change");
            audit.record(user,principal.claims().sid(),"PASSWORD_CHANGED",user.id(),requestId,Map.of());
        });
    }
}
