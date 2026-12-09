package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthService;
import it.cnr.ilc.lexoauth.audit.*;
import java.time.Instant;
import java.sql.Timestamp;
import it.cnr.ilc.lexoauth.authorization.AuthorizationService;
import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.resource.CatalogService;
import it.cnr.ilc.lexoauth.session.*;
import it.cnr.ilc.lexoauth.user.*;
import jakarta.servlet.http.Cookie;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Real PostgreSQL: isolated Testcontainers 18 by default; TEST_DB_URL only for a disposable test database. */
@SpringBootTest
@AutoConfigureMockMvc(print=org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint.NONE)
@org.springframework.test.context.ActiveProfiles("test")
class AuthIntegrationIT {
    private static final String TEMP="Temporary passphrase for tests 🔒";
    private static final String NEXT="Changed passphrase for tests 🔐";
    private static final String ROOT="https://example.org/lexicon/a";
    @DynamicPropertySource static void config(DynamicPropertyRegistry r) throws Exception {
        AuthTestEnvironment.configure(r);
    }
    @Autowired it.cnr.ilc.lexoauth.config.InstallationProperties installationSettings;
    @Autowired BootstrapAdmin bootstrap;
    @Autowired JdbcTemplate db;
    @Autowired AuthService auth;
    @Autowired LiveIdentity identity;
    @Autowired TokenCodec tokens;
    @Autowired UserService users;
    @Autowired UserRepository repository;
    @Autowired CatalogService catalog;
    @Autowired AuthorizationService authorization;
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired io.micrometer.core.instrument.MeterRegistry metrics;
    @Autowired it.cnr.ilc.lexoauth.resource.CatalogSyncService sync;
    @Autowired it.cnr.ilc.lexoauth.resource.SyncExpiry syncExpiry;
    @Autowired it.cnr.ilc.lexoauth.session.SessionAdministration sessionAdmin;
    @Autowired it.cnr.ilc.lexoauth.audit.AuditIngestion ingestion;
    @Autowired it.cnr.ilc.lexoauth.audit.HistoryService history;
    @Autowired it.cnr.ilc.lexoauth.security.PersistentLimits limits;
    @Autowired it.cnr.ilc.lexoauth.security.Secrets secrets;
    @Autowired it.cnr.ilc.lexoauth.config.SecurityProperties securitySettings;
    @Autowired it.cnr.ilc.lexoauth.config.AuthProperties authSettings;
    @Autowired it.cnr.ilc.lexoauth.config.PresenceProperties presenceSettings;
    @Autowired org.springframework.transaction.PlatformTransactionManager transactions;
    @Autowired it.cnr.ilc.lexoauth.operations.RetentionService retention;
    LiveIdentity.Principal admin;
    @BeforeEach void reset() {
        db.execute("TRUNCATE request_limits,users,resource_catalog,user_resources,sessions,refresh_tokens,access_tokens,password_change_challenges,login_attempts,resource_sync_runs,resource_sync_items,audit_events,security_events CASCADE");
        db.update("INSERT INTO installation_state(id) VALUES(true)");
        assertThat(bootstrap.create("admin.one",TEMP)).isTrue();
        var setup=auth.login("admin.one",TEMP,"127.0.0.1","test");
        auth.changePassword(identity.authenticate(setup.passwordChangeToken(),true),null,NEXT,"test");
        admin=identity.authenticate(auth.login("admin.one",NEXT,"127.0.0.1","test").accessToken(),false);
    }
    private UserView create(String name,Role role,List<String> uris) {
        return users.create(admin,new UserService.Create(name,TEMP,role,null,null,uris),"test");
    }
    private AuthService.LoginResult ordinary(String name) {
        var setup=auth.login(name,TEMP,"127.0.0.1","test");
        auth.changePassword(identity.authenticate(setup.passwordChangeToken(),true),null,NEXT,"test");
        return auth.login(name,NEXT,"127.0.0.1","test");
    }
    private String sessionCsrf(String refresh) throws Exception {
        var response=mvc.perform(get("/api/v1/auth/csrf").cookie(new Cookie("lexo_refresh",refresh)))
                .andExpect(status().isOk()).andReturn().getResponse();
        return json.readTree(response.getContentAsString()).get("csrfToken").asText();
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"logout-all","password-reset","disable"})
    void A21_httpRevocationInvalidatesEveryAccessAndRefresh(String action) throws Exception {
        String name="revocation."+action;
        var user=create(name,Role.EDITOR,List.of());
        var one=ordinary(name);
        var rotated=auth.refresh(one.refresh(),"test");
        var two=auth.login(name,NEXT,"127.0.0.2","test");
        String firstCsrf=sessionCsrf(rotated.refresh()),secondCsrf=sessionCsrf(two.refresh());
        if(action.equals("logout-all")) {
            mvc.perform(post("/api/v1/auth/logout-all").header("Authorization","Bearer "+rotated.accessToken()))
                    .andExpect(status().isNoContent());
        } else if(action.equals("password-reset")) {
            mvc.perform(post("/api/v1/users/"+user.id()+"/password-reset").header("Authorization","Bearer "+adminToken())
                    .contentType("application/json").content(json.writeValueAsString(Map.of("temporaryPassword",TEMP))))
                    .andExpect(status().isNoContent());
        } else {
            mvc.perform(patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+adminToken())
                    .header("If-Match","\""+users.view(user.id()).version()+"\"")
                    .contentType("application/json").content("{\"state\":\"DISABLED\"}"))
                    .andExpect(status().isOk());
        }
        for(String bearer:List.of(one.accessToken(),rotated.accessToken(),two.accessToken())) {
            mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+bearer)).andExpect(status().isUnauthorized());
            mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+bearer)
                    .header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE))).andExpect(status().isUnauthorized());
        }
        for(var pair:List.of(Map.entry(rotated.refresh(),firstCsrf),Map.entry(two.refresh(),secondCsrf)))
            mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",pair.getValue())
                    .cookie(new Cookie("lexo_refresh",pair.getKey()),new Cookie("XSRF-TOKEN",pair.getValue())))
                    .andExpect(status().isUnauthorized());
        assertThat(db.queryForObject("SELECT count(*) FROM sessions WHERE user_id=? AND revoked_at IS NULL",Long.class,user.id())).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM access_tokens a JOIN sessions s ON s.id=a.session_id WHERE s.user_id=? AND a.revoked_at IS NULL",Long.class,user.id())).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM refresh_tokens r JOIN sessions s ON s.id=r.session_id WHERE s.user_id=? AND r.revoked_at IS NULL",Long.class,user.id())).isZero();
        assertThat(identity.authenticate(adminToken(),false).user().id()).isEqualTo(admin.user().id());
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"refresh,missing-header","refresh,missing-cookie","refresh,mismatch","refresh,tampered","refresh,cross-site","refresh,other-session",
        "logout,missing-header","logout,missing-cookie","logout,mismatch","logout,tampered","logout,cross-site","logout,other-session"})
    void A39_invalidCookieActionDoesNotConsumeOrRevokeSession(String action,String failure) throws Exception {
        create("csrf.editor",Role.EDITOR,List.of());var login=ordinary("csrf.editor");
        String csrf=sessionCsrf(login.refresh()),header=csrf,cookie=csrf;
        if(failure.equals("missing-header")) header=null;
        if(failure.equals("missing-cookie")) cookie=null;
        if(failure.equals("mismatch")) cookie="mismatching-cookie";
        if(failure.equals("tampered")) {
            header=csrf.substring(0,csrf.indexOf('.')+1)+"invalid-mac";cookie=header;
        }
        if(failure.equals("other-session")) {
            var other=auth.login("csrf.editor",NEXT,"127.0.0.2","test");header=sessionCsrf(other.refresh());cookie=header;
        }
        var request=post("/api/v1/auth/"+action).header("Origin","http://localhost:3000")
                .cookie(new Cookie("lexo_refresh",login.refresh()));
        if(header!=null) request.header("X-CSRF-Token",header);
        if(cookie!=null) request.cookie(new Cookie("XSRF-TOKEN",cookie));
        if(failure.equals("cross-site")) request.header("Sec-Fetch-Site","cross-site");
        mvc.perform(request).andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("CSRF_INVALID"));
        assertThat(db.queryForObject("SELECT used_at FROM refresh_tokens WHERE token_hash=?",Timestamp.class,it.cnr.ilc.lexoauth.security.Secrets.hash(login.refresh()))).isNull();
        assertThat(identity.authenticate(login.accessToken(),false).user().username()).isEqualTo("csrf.editor");
        mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").isString());
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"missing-header","missing-cookie","mismatch","tampered","cross-site","session-bound"})
    void A39_invalidLoginCsrfDoesNotIssueSessionOrConsumeLoginQuota(String failure) throws Exception {
        var response=mvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn().getResponse();
        String csrf=json.readTree(response.getContentAsString()).get("csrfToken").asText(),header=csrf,cookie=csrf;
        if(failure.equals("missing-header")) header=null;
        if(failure.equals("missing-cookie")) cookie=null;
        if(failure.equals("mismatch")) cookie="mismatching-cookie";
        if(failure.equals("tampered")) { header=csrf.substring(0,csrf.indexOf('.')+1)+"invalid-mac";cookie=header; }
        if(failure.equals("session-bound")) {
            var login=auth.login("admin.one",NEXT,"127.0.0.2","test");header=sessionCsrf(login.refresh());cookie=header;
        }
        long sessionsBefore=rows("sessions"),refreshBefore=rows("refresh_tokens"),accessBefore=rows("access_tokens"),quotaBefore=rows("login_attempts");
        var request=post("/api/v1/auth/login").header("Origin","http://localhost:3000").contentType("application/json")
                .content(json.writeValueAsString(Map.of("username","admin.one","password",NEXT)));
        if(header!=null) request.header("X-CSRF-Token",header);
        if(cookie!=null) request.cookie(new Cookie("XSRF-TOKEN",cookie));
        if(failure.equals("cross-site")) request.header("Sec-Fetch-Site","cross-site");
        mvc.perform(request).andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("CSRF_INVALID"));
        assertThat(rows("sessions")).isEqualTo(sessionsBefore);assertThat(rows("refresh_tokens")).isEqualTo(refreshBefore);
        assertThat(rows("access_tokens")).isEqualTo(accessBefore);assertThat(rows("login_attempts")).isEqualTo(quotaBefore);
        // Same nonce still admits an ordinary login, including the documented Referer fallback.
        mvc.perform(post("/api/v1/auth/login").header("Referer","http://localhost:3000/login").header("Sec-Fetch-Site","same-site")
                .header("X-CSRF-Token",csrf).cookie(new Cookie("XSRF-TOKEN",csrf)).contentType("application/json")
                .content(json.writeValueAsString(Map.of("username","admin.one","password",NEXT))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").isString());
    }
    @Test void A01_A02_migrationAndIdempotentBootstrap() {
        assertThat(bootstrap.create("other.admin",TEMP)).isFalse();
        assertThat(db.queryForObject("SELECT count(*) FROM users WHERE role='ADMINISTRATOR'",Integer.class)).isEqualTo(1);
        assertThat(db.queryForObject("SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('users','resource_catalog','user_resources','sessions','refresh_tokens','access_tokens','password_change_challenges','login_attempts','resource_sync_runs','resource_sync_items','audit_events','security_events')",Integer.class)).isEqualTo(12);
    }
    @Test void databaseTimeoutsReachRealPoolDriverAndJdbcTemplate() {
        var pool=(com.zaxxer.hikari.HikariDataSource)db.getDataSource();
        assertThat(pool.getConnectionTimeout()).isEqualTo(3000);
        assertThat(pool.getValidationTimeout()).isEqualTo(1000);
        assertThat(pool.getDataSourceProperties().getProperty("connectTimeout")).isEqualTo("3");
        assertThat(pool.getDataSourceProperties().getProperty("socketTimeout")).isEqualTo("10");
        assertThat(db.getQueryTimeout()).isEqualTo(5);
    }
    @Test void queryTimeoutRollsBackMutationAndLeavesDatabaseUsable() {
        UUID event=UUID.randomUUID();
        assertThatThrownBy(()->new org.springframework.transaction.support.TransactionTemplate(transactions).executeWithoutResult(status->{
            db.update("INSERT INTO security_events(id,type,request_id,result) VALUES(?,'LOGIN_FAILURE','query-timeout','DENIED')",event);
            db.queryForObject("SELECT pg_sleep(10)",Object.class);
        })).isInstanceOf(org.springframework.dao.QueryTimeoutException.class);
        assertThat(db.queryForObject("SELECT count(*) FROM security_events WHERE id=?",Long.class,event)).isZero();
        assertThat(db.queryForObject("SELECT 1",Integer.class)).isEqualTo(1);
        assertThat(identity.authenticate(adminToken(),false).user().id()).isEqualTo(admin.user().id());
    }
    @Test void A03_A04_A05_createRolesCaseUniquenessAndLogicalDelete() {
        for(Role role:Role.values()) assertThat(create("user."+role.name().toLowerCase(Locale.ROOT),role,List.of()).role()).isEqualTo(role);
        var user=create("Maria",Role.EDITOR,List.of());
        assertThat(user.mustChangePassword()).isTrue();
        users.delete(admin,user.id(),"test");
        assertThat(users.view(user.id()).state()).isEqualTo("DELETED");
        assertThatThrownBy(()->create("MARIA",Role.VIEWER,List.of())).isInstanceOf(ApiException.class).hasMessage("USERNAME_ALREADY_EXISTS");
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='USER_DELETED'",Integer.class)).isEqualTo(1);
    }
    @Test void A08_A09_failedLoginIsGenericAndThrottlePersists() {
        for(int i=0;i<5;i++) {
            assertThatThrownBy(()->auth.login("unknown.user",TEMP,"192.0.2.1","test")).hasMessage("INVALID_CREDENTIALS");
            if(i<4) db.update("UPDATE login_attempts SET blocked_until=NULL");
        }
        assertThatThrownBy(()->auth.login("unknown.user",TEMP,"192.0.2.1","test")).hasMessage("RATE_LIMITED");
        assertThatThrownBy(()->auth.login("admin.one","incorrect password","192.0.2.2","test")).hasMessage("INVALID_CREDENTIALS");
        assertThat(db.queryForObject("SELECT failed_count FROM login_attempts WHERE failed_count=5 AND principal_key<>repeat('0',64) AND ip_key<>repeat('0',64)",Integer.class)).isEqualTo(5);
        assertThat(db.queryForObject("SELECT count(*) FROM security_events WHERE type='LOGIN_FAILURE'",Integer.class)).isEqualTo(6);
    }
    @Test void A10_A11_A12_setupTokenIsLimitedAndOneUse() throws Exception {
        create("new.editor",Role.EDITOR,List.of()); var setup=auth.login("new.editor",TEMP,"127.0.0.1","test");
        assertThat(setup.accessToken()).isNull(); assertThat(setup.refresh()).isNull();
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+setup.passwordChangeToken())).andExpect(status().isUnauthorized());
        auth.changePassword(identity.authenticate(setup.passwordChangeToken(),true),null,NEXT,"test");
        assertThatThrownBy(()->identity.authenticate(setup.passwordChangeToken(),true)).hasMessage("INVALID_TOKEN");
        assertThatThrownBy(()->auth.login("new.editor",TEMP,"127.0.0.1","test")).hasMessage("INVALID_CREDENTIALS");
        assertThat(auth.login("new.editor",NEXT,"127.0.0.1","test").accessToken()).isNotBlank();
    }
    @Test void A16_signedUnregisteredTokenDenied() {
        var token=tokens.issue(admin.user().id(),admin.claims().sid(),false);
        assertThatThrownBy(()->identity.authenticate(token.token(),false)).hasMessage("INVALID_TOKEN");
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={
        "missing-iss","missing-aud","missing-kid","missing-typ","missing-token_use","missing-nbf","missing-iat","missing-exp","missing-sub","missing-sid","missing-jti",
        "wrong-iss","wrong-aud","wrong-kid","wrong-typ","wrong-use","future-nbf","future-iat","expired","excessive-ttl","invalid-sub","invalid-sid","invalid-jti","unregistered-jti","jku","x5u"})
    void A15_A16_A33_httpRejectsInvalidSignedEnvelopesEvenWithValidServiceKey(String scenario) throws Exception {
        String valid=adminToken(),invalid=JwtRejectionTokens.mutate(valid,scenario),service=Files.readString(TestKeys.SERVICE);
        String code=scenario.equals("expired")?"TOKEN_EXPIRED":"INVALID_TOKEN";
        long sessionsBefore=rows("sessions"),accessBefore=rows("access_tokens");
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+invalid))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value(code));
        for(String path:List.of("/api/v1/internal/tokens/introspect","/api/v1/internal/authorization/check","/api/v1/internal/authorization/filter")) {
            var request=post(path).header("X-LexO-Service-Key",service).header("Authorization","Bearer "+invalid).contentType("application/json");
            if(path.endsWith("check")) request.content(json.writeValueAsString(Map.of("operation","READ","resourceUris",List.of(ROOT))));
            if(path.endsWith("filter")) request.content(json.writeValueAsString(Map.of("resourceUris",List.of(ROOT))));
            var response=mvc.perform(request).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value(code))
                    .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                    .andExpect(jsonPath("$.userId").doesNotExist()).andExpect(jsonPath("$.allowed").doesNotExist()).andReturn().getResponse();
            assertThat(response.getContentAsString().contains(invalid)).isFalse();
        }
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+valid)).andExpect(status().isOk());
        assertThat(rows("sessions")).isEqualTo(sessionsBefore);assertThat(rows("access_tokens")).isEqualTo(accessBefore);
        assertThat(db.queryForObject("SELECT revoked_at IS NULL FROM sessions WHERE id=?",Boolean.class,admin.claims().sid())).isTrue();
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"absent","wrong-scheme","malformed","bad-signature","setup"})
    void A33_serviceKeyCannotSubstituteForUserAuthentication(String scenario) throws Exception {
        String bearer=switch(scenario) {
            case "absent" -> null;
            case "wrong-scheme" -> "Basic synthetic-credential";
            case "malformed" -> "Bearer invalid.jwt.envelope";
            case "bad-signature" -> {
                String valid=adminToken();yield "Bearer "+valid.substring(0,valid.lastIndexOf('.')+1)+"invalid-signature";
            }
            case "setup" -> "Bearer "+tokens.issue(admin.user().id(),admin.claims().sid(),true).token();
            default -> throw new IllegalArgumentException();
        };
        for(String path:List.of("/api/v1/internal/tokens/introspect","/api/v1/internal/authorization/check","/api/v1/internal/authorization/filter")) {
            var request=post(path).header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE)).contentType("application/json");
            if(bearer!=null) request.header("Authorization",bearer);
            if(path.endsWith("check")) request.content(json.writeValueAsString(Map.of("operation","READ","resourceUris",List.of(ROOT))));
            if(path.endsWith("filter")) request.content(json.writeValueAsString(Map.of("resourceUris",List.of(ROOT))));
            mvc.perform(request).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_TOKEN"))
                    .andExpect(jsonPath("$.userId").doesNotExist()).andExpect(jsonPath("$.allowedUris").doesNotExist());
        }
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE))
                .header("Authorization","Bearer "+adminToken())).andExpect(status().isOk()).andExpect(jsonPath("$.active").value(true));
    }
    @Test void A18_refreshConcurrencyCommitsReplayRevocation() throws Exception {
        create("concurrent.user",Role.EDITOR,List.of()); var login=ordinary("concurrent.user");
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);
            Callable<String> refresh=()->{ barrier.await(); try { return auth.refresh(login.refresh(),"test").accessToken(); } catch(ApiException e) { return e.code(); } };
            var first=executor.submit(refresh); var second=executor.submit(refresh);
            var results=List.of(first.get(15,TimeUnit.SECONDS),second.get(15,TimeUnit.SECONDS));
            assertThat(results.stream().filter("REFRESH_TOKEN_REUSE"::equals).count()).isEqualTo(1);
            assertThatThrownBy(()->identity.authenticate(login.accessToken(),false)).hasMessage("SESSION_REVOKED");
            assertThat(db.queryForObject("SELECT count(*) FROM access_tokens WHERE session_id=? AND revoked_at IS NULL",Integer.class,login.sessionId())).isZero();
        }
    }
    @Test void A19_A21_multiSessionLogoutAndPasswordReset() {
        var user=create("two.sessions",Role.EDITOR,List.of()); var one=ordinary("two.sessions"); var two=auth.login("two.sessions",NEXT,"127.0.0.2","test");
        auth.logout(one.sessionId(),"test");
        assertThatThrownBy(()->identity.authenticate(one.accessToken(),false)).hasMessage("SESSION_REVOKED");
        assertThat(identity.authenticate(two.accessToken(),false).user().id()).isEqualTo(user.id());
        users.reset(admin,user.id(),TEMP,"test");
        assertThatThrownBy(()->identity.authenticate(two.accessToken(),false)).hasMessage("SESSION_REVOKED");
        assertThatThrownBy(()->auth.refresh(two.refresh(),"test")).isInstanceOf(ApiException.class);
    }
    @Test void A23_A24_A25_A26_A27_A28_A30_exactAllRootsAndImmediateRevocations() {
        String second="https://example.org/dictionary/a";
        catalog.upsert(List.of(new CatalogService.Root(ROOT,CatalogService.Kind.LEXICON,null),new CatalogService.Root(second,CatalogService.Kind.DICTIONARY,null)),"test");
        var editor=create("assigned.editor",Role.EDITOR,List.of(ROOT)); var login=ordinary("assigned.editor"); var p=identity.authenticate(login.accessToken(),false);
        assertThat(authorization.check(p,new AuthorizationService.Check(AuthorizationService.Operation.WRITE,List.of(ROOT)),"test").allowed()).isTrue();
        assertThat(authorization.check(p,new AuthorizationService.Check(AuthorizationService.Operation.WRITE,List.of(ROOT,second)),"test").allowed()).isFalse();
        assertThat(authorization.check(p,new AuthorizationService.Check(AuthorizationService.Operation.READ,List.of(ROOT+"#x")),"test").allowed()).isFalse();
        assertThat(users.grants(admin,editor.id(),List.of(ROOT,second),false,"test").get("added")).containsExactly(second);
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='RESOURCE_GRANTED' AND resource_uri=?",Integer.class,second)).isEqualTo(1);
        long events=db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='RESOURCE_GRANTED'",Long.class);
        assertThat(users.grants(admin,editor.id(),List.of(ROOT,second),false,"test").get("added")).isEmpty();
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='RESOURCE_GRANTED'",Long.class)).isEqualTo(events);
        var latest=users.view(editor.id()); users.patch(admin,editor.id(),latest.version(),Map.of("role","VIEWER"),"test");
        assertThat(authorization.check(p,new AuthorizationService.Check(AuthorizationService.Operation.WRITE,List.of(ROOT)),"test").allowed()).isFalse();
        users.grants(admin,editor.id(),List.of(ROOT),true,"test");
        assertThat(authorization.filter(p,List.of(ROOT,second))).containsExactly(second);
        assertThat(authorization.check(admin,new AuthorizationService.Check(AuthorizationService.Operation.WRITE,List.of(ROOT,second)),"test").allowed()).isTrue();
        assertThatThrownBy(()->users.grants(admin,admin.user().id(),List.of(ROOT),false,"test")).hasMessage("INVALID_RESOURCE_SET");
        catalog.deactivate(List.of(second),"test");
        assertThat(authorization.filter(p,List.of(second))).isEmpty();
        assertThatThrownBy(()->users.grants(admin,editor.id(),List.of(ROOT,second),false,"test")).hasMessage("RESOURCE_INACTIVE");
        assertThat(repository.resources(editor.id(),false)).containsExactly(second);
    }
    private org.springframework.test.web.servlet.ResultActions httpAuthorization(String bearer,String operation,List<String> uris) throws Exception {
        return mvc.perform(post("/api/v1/internal/authorization/check").header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE))
                .header("Authorization","Bearer "+bearer).contentType("application/json")
                .content(json.writeValueAsString(Map.of("operation",operation,"resourceUris",uris))));
    }

    @Test void catalogSyncAndGrantsSupportTextCorpusAndWordnet() throws Exception {
        String text = "urn:lexo:test:text";
        String corpus = "urn:lexo:test:corpus";
        String wordnet = "urn:lexo:test:wordnet";
        var id = UUID.randomUUID();
        sync.start(id);
        sync.batch(id, List.of(
                new CatalogService.Root(text, CatalogService.Kind.TEXT, null),
                new CatalogService.Root(corpus, CatalogService.Kind.CORPUS, null),
                new CatalogService.Root(wordnet, CatalogService.Kind.WORDNET, null)));
        sync.complete(id, "test");
        var editor = create("catalog.editor", Role.EDITOR, List.of(text, corpus));
        var login = ordinary("catalog.editor");
        httpFilter(login.accessToken(), List.of(text, corpus, wordnet))
                .andExpect(status().isOk()).andExpect(uriArray("allowedUris", List.of(text, corpus)));
        httpAuthorization(login.accessToken(), "WRITE", List.of(text, corpus, wordnet))
                .andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(false));
        users.grants(admin, editor.id(), List.of(wordnet), false, "test");
        httpAuthorization(login.accessToken(), "WRITE", List.of(text, corpus, wordnet))
                .andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(true));
    }
    private org.springframework.test.web.servlet.ResultActions httpFilter(String bearer,List<String> uris) throws Exception {
        return mvc.perform(post("/api/v1/internal/authorization/filter").header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE))
                .header("Authorization","Bearer "+bearer).contentType("application/json")
                .content(json.writeValueAsString(Map.of("resourceUris",uris))));
    }
    private org.springframework.test.web.servlet.ResultMatcher uriArray(String field,List<String> expected) {
        return result->{
            var array=json.readTree(result.getResponse().getContentAsString()).get(field);
            assertThat(array).isNotNull();assertThat(array.isArray()).isTrue();
            List<String> actual=new ArrayList<>();for(var item:array) actual.add(item.asText());
            assertThat(actual).containsExactlyElementsOf(expected);
        };
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
        "ADMINISTRATOR,READ,true","ADMINISTRATOR,WRITE,true","ADMINISTRATOR,LOCK,true","ADMINISTRATOR,ROOT_MANAGE,true","ADMINISTRATOR,ADMIN_ONLY,true",
        "REVIEWER,READ,true","REVIEWER,WRITE,true","REVIEWER,LOCK,true","REVIEWER,ROOT_MANAGE,false","REVIEWER,ADMIN_ONLY,false",
        "EDITOR,READ,true","EDITOR,WRITE,true","EDITOR,LOCK,false","EDITOR,ROOT_MANAGE,false","EDITOR,ADMIN_ONLY,false",
        "VIEWER,READ,true","VIEWER,WRITE,false","VIEWER,LOCK,false","VIEWER,ROOT_MANAGE,false","VIEWER,ADMIN_ONLY,false"})
    void A28_A29_httpRoleMatrixAndFilterRequireLiveGrants(Role role,String operation,boolean roleAllows) throws Exception {
        String other="https://example.org/lexicon/unassigned";
        catalog.upsert(List.of(root(ROOT),root(other)),"matrix-test");
        var user=create("matrix.user",role,role==Role.ADMINISTRATOR?List.of():List.of(ROOT));var login=ordinary("matrix.user");
        boolean administrative=Set.of("ROOT_MANAGE","ADMIN_ONLY").contains(operation);
        httpAuthorization(login.accessToken(),operation,administrative?List.of():List.of(ROOT))
                .andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(roleAllows))
                .andExpect(jsonPath("$.reasonCode").value(roleAllows?"ALLOWED":"ROLE_FORBIDDEN"))
                .andExpect(jsonPath("$.userId").value(user.id().toString())).andExpect(jsonPath("$.role").value(role.name()));
        if(!administrative) {
            boolean allowed=role==Role.ADMINISTRATOR;
            String reason=allowed?"ALLOWED":roleAllows?"MISSING_RESOURCE_PERMISSION":"ROLE_FORBIDDEN";
            httpAuthorization(login.accessToken(),operation,List.of(other))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(allowed)).andExpect(jsonPath("$.reasonCode").value(reason));
        }
        httpFilter(login.accessToken(),List.of(other,ROOT)).andExpect(status().isOk())
                .andExpect(uriArray("allowedUris",role==Role.ADMINISTRATOR?List.of(other,ROOT):List.of(ROOT)));
        if(role==Role.ADMINISTRATOR) assertThat(repository.resources(user.id(),false)).isEmpty();
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={
        "https://example.org/lexicon","https://example.org/lexicon/ax","https://example.org/lexicon/a#entry",
        "https://example.org/lexicon/A","https://example.org/lexicon/%61","http://example.org/lexicon/a","https://example.org/lexicon/a/"})
    void A23_httpAuthorizationNeverNormalizesOrMatchesUriPrefixes(String other) throws Exception {
        catalog.upsert(List.of(root(ROOT),root(other)),"exact-test");create("exact.editor",Role.EDITOR,List.of(ROOT));var login=ordinary("exact.editor");
        httpAuthorization(login.accessToken(),"READ",List.of(ROOT)).andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(true));
        httpAuthorization(login.accessToken(),"READ",List.of(other)).andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false)).andExpect(jsonPath("$.reasonCode").value("MISSING_RESOURCE_PERMISSION"));
        httpFilter(login.accessToken(),List.of(other,ROOT)).andExpect(status().isOk()).andExpect(uriArray("allowedUris",List.of(ROOT)));
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"missing","inactive"})
    void A24_httpGrantBatchWithInvalidRootIsAtomicAndAuthorizationDeniesIt(String state) throws Exception {
        String other="https://example.org/lexicon/invalid";catalog.upsert(List.of(root(ROOT)),"grant-test");
        if(state.equals("inactive")) { catalog.upsert(List.of(root(other)),"grant-test");catalog.deactivate(List.of(other),"grant-test"); }
        var user=create("atomic.editor",Role.EDITOR,List.of());var login=ordinary("atomic.editor");
        var before=users.view(user.id());long auditBefore=rows("audit_events");
        String reason=state.equals("missing")?"RESOURCE_NOT_REGISTERED":"RESOURCE_INACTIVE";
        mvc.perform(post("/api/v1/users/"+user.id()+"/resources").header("Authorization","Bearer "+adminToken()).contentType("application/json")
                .content(json.writeValueAsString(Map.of("uris",List.of(ROOT,other)))))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value(reason));
        assertThat(repository.resources(user.id(),false)).isEmpty();assertThat(users.view(user.id())).isEqualTo(before);assertThat(rows("audit_events")).isEqualTo(auditBefore);
        httpAuthorization(login.accessToken(),"READ",List.of(other)).andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false)).andExpect(jsonPath("$.reasonCode").value(reason));
        httpFilter(login.accessToken(),List.of(ROOT,other)).andExpect(status().isOk()).andExpect(jsonPath("$.allowedUris").isEmpty());
    }
    @Test void A25_A26_A27_A30_httpGrantIdempotenceRoleChangeAndRevocationUseTheSameJwt() throws Exception {
        String other="https://example.org/dictionary/live";catalog.upsert(List.of(root(ROOT),root(other)),"live-test");
        var user=create("live.editor",Role.EDITOR,List.of());var login=ordinary("live.editor");String bearer=login.accessToken();
        for(int i=0;i<2;i++) {
            mvc.perform(post("/api/v1/users/"+user.id()+"/resources").header("Authorization","Bearer "+adminToken()).contentType("application/json")
                    .content(json.writeValueAsString(Map.of("uris",List.of(ROOT,other)))))
                    .andExpect(status().isOk()).andExpect(uriArray(i==0?"added":"alreadyAssigned",List.of(ROOT,other)));
            assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='RESOURCE_GRANTED' AND resource_uri IN (?,?)",Long.class,ROOT,other)).isEqualTo(2);
            assertThat(users.view(user.id()).authzVersion()).isEqualTo(user.authzVersion()+1);
        }
        httpAuthorization(bearer,"WRITE",List.of(ROOT,other)).andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(true));
        var version=users.view(user.id()).version();
        mvc.perform(patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+adminToken()).header("If-Match","\""+version+"\"")
                .contentType("application/json").content("{\"role\":\"VIEWER\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("VIEWER"));
        httpAuthorization(bearer,"WRITE",List.of(ROOT,other)).andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false)).andExpect(jsonPath("$.reasonCode").value("ROLE_FORBIDDEN"));
        httpAuthorization(bearer,"READ",List.of(ROOT,other)).andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(true));
        mvc.perform(post("/api/v1/users/"+user.id()+"/resources/removals").header("Authorization","Bearer "+adminToken()).contentType("application/json")
                .content(json.writeValueAsString(Map.of("uris",List.of(ROOT)))))
                .andExpect(status().isOk()).andExpect(uriArray("removed",List.of(ROOT)));
        httpAuthorization(bearer,"READ",List.of(ROOT,other)).andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false)).andExpect(jsonPath("$.reasonCode").value("MISSING_RESOURCE_PERMISSION"));
        httpFilter(bearer,List.of(ROOT,other)).andExpect(status().isOk()).andExpect(uriArray("allowedUris",List.of(other)));
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE)).header("Authorization","Bearer "+bearer))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("VIEWER"))
                .andExpect(jsonPath("$.authzVersion").value(user.authzVersion()+3));
    }
    @Test void A30_httpWriteOnTwoRootsNeverPartiallyAuthorizesAnEditorAssignedOnlyOne() throws Exception {
        String other="https://example.org/lexicon/second";catalog.upsert(List.of(root(ROOT),root(other)),"all-test");
        create("all.editor",Role.EDITOR,List.of(ROOT));var login=ordinary("all.editor");
        httpAuthorization(login.accessToken(),"WRITE",List.of(ROOT)).andExpect(status().isOk()).andExpect(jsonPath("$.allowed").value(true));
        httpAuthorization(login.accessToken(),"WRITE",List.of(ROOT,other)).andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false)).andExpect(jsonPath("$.reasonCode").value("MISSING_RESOURCE_PERMISSION"));
        httpFilter(login.accessToken(),List.of(ROOT,other)).andExpect(status().isOk()).andExpect(uriArray("allowedUris",List.of(ROOT)));
    }
    @Test void A07_concurrentAdminDisableCannotLeaveZero() throws Exception {
        var second=create("admin.two",Role.ADMINISTRATOR,List.of()); var login=ordinary("admin.two"); var p=identity.authenticate(login.accessToken(),false);
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);
            Callable<String> one=()->{barrier.await();try{users.patch(admin,second.id(),users.view(second.id()).version(),Map.of("state","DISABLED"),"test");return "OK";}catch(ApiException e){return e.code();}};
            Callable<String> two=()->{barrier.await();try{users.patch(p,admin.user().id(),users.view(admin.user().id()).version(),Map.of("state","DISABLED"),"test");return "OK";}catch(ApiException e){return e.code();}};
            var a=executor.submit(one);var b=executor.submit(two);assertThat(List.of(a.get(15,TimeUnit.SECONDS),b.get(15,TimeUnit.SECONDS))).contains("OK");
            assertThat(db.queryForObject("SELECT count(*) FROM users WHERE role='ADMINISTRATOR' AND state='ACTIVE'",Integer.class)).isEqualTo(1);
        }
        var last=db.query("SELECT * FROM users WHERE role='ADMINISTRATOR' AND state='ACTIVE'",User::map).getFirst();
        var active=identity.authenticate(auth.login(last.username(),NEXT,"127.0.0.1","test").accessToken(),false);
        assertThatThrownBy(()->users.patch(active,last.id(),last.version(),Map.of("role","VIEWER"),"test")).hasMessage("LAST_ACTIVE_ADMIN");
    }
    @Test void A06_A32_browserAndInternalBoundaries() throws Exception {
        create("ordinary.viewer",Role.VIEWER,List.of()); var login=ordinary("ordinary.viewer");
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
        String service=Files.readString(TestKeys.SERVICE);
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+login.accessToken()).header("X-LexO-Service-Key",service))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("VIEWER"));
        mvc.perform(post("/api/v1/internal/resources/upsert").header("X-LexO-Service-Key",service).header("Origin","http://localhost:3000")
                .contentType("application/json").content("{}" )).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/unknown").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        mvc.perform(get("/.well-known/jwks.json")).andExpect(status().isOk()).andExpect(jsonPath("$.keys[0].d").doesNotExist());
    }
    @Test void csrfLoginHasSignedDoubleSubmitAndNoSecretResponse() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType("application/json").content(json.writeValueAsString(Map.of("username","admin.one","password",NEXT))))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("CSRF_INVALID"));
        var response=mvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn().getResponse();
        String csrf=json.readTree(response.getContentAsString()).get("csrfToken").asText();
        mvc.perform(post("/api/v1/auth/login").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("XSRF-TOKEN",csrf)).contentType("application/json").content(json.writeValueAsString(Map.of("username","admin.one","password",NEXT))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").isString()).andExpect(jsonPath("$.user.passwordHash").doesNotExist())
                .andExpect(header().string("Cache-Control","no-store"));
    }
    @Test void presenceIsGlobalAndLogoutLastSessionIsOffline() throws Exception {
        var user=create("online.viewer",Role.VIEWER,List.of());var login=ordinary("online.viewer");
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2));
        auth.logout(login.sessionId(),"test");
        assertThat(db.queryForObject("SELECT count(*) FROM sessions WHERE user_id=? AND revoked_at IS NULL",Integer.class,user.id())).isZero();
        db.update("UPDATE sessions SET last_seen_at=now()-interval '91 seconds' WHERE user_id=?",admin.user().id());
        var bearer=auth.login("admin.one",NEXT,"127.0.0.1","test").accessToken();
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+bearer)).andExpect(status().isOk()).andExpect(jsonPath("$.count").value(1));
    }
    @Test void optimisticVersionRejectsLostUpdate() {
        var user=create("versioned.user",Role.EDITOR,List.of());
        users.patch(admin,user.id(),user.version(),Map.of("displayName","First edit"),"test");
        assertThatThrownBy(()->users.patch(admin,user.id(),user.version(),Map.of("displayName","Lost edit"),"test")).hasMessage("USER_VERSION_CONFLICT");
        assertThat(users.view(user.id()).displayName()).isEqualTo("First edit");
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"absolute","idle"})
    void expiredSessionIsDeniedConsistentlyByHttpListingPresenceAndMetrics(String expiry) throws Exception {
        var user=create("expired.viewer",Role.VIEWER,List.of());var login=ordinary("expired.viewer");
        String csrf=sessionCsrf(login.refresh());
        if(expiry.equals("absolute")) db.update("UPDATE sessions SET absolute_expires_at=now() WHERE id=?",login.sessionId());
        else db.update("UPDATE sessions SET last_refresh_at=now()-(? * interval '1 second') WHERE id=?",authSettings.refreshIdleTtlSeconds(),login.sessionId());
        // Age only the session fixture: the JWT and refresh credential themselves remain unexpired.
        assertThat(tokens.verify(login.accessToken(),false).sid()).isEqualTo(login.sessionId());
        assertThat(db.queryForObject("SELECT expires_at>now() FROM refresh_tokens WHERE token_hash=?",Boolean.class,secrets.hash(login.refresh()))).isTrue();
        var before=db.queryForMap("SELECT absolute_expires_at,last_refresh_at,last_seen_at,last_activity_at FROM sessions WHERE id=?",login.sessionId());
        long accessBefore=rows("access_tokens"),refreshBefore=rows("refresh_tokens");
        for(String path:List.of("/api/v1/auth/me","/api/v1/presence/heartbeat","/api/v1/presence/activity")) {
            var request=path.endsWith("me")?get(path):post(path);
            mvc.perform(request.header("Authorization","Bearer "+login.accessToken()))
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("SESSION_REVOKED"));
        }
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+login.accessToken())
                .header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("SESSION_REVOKED"));
        mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("SESSION_REVOKED"));
        mvc.perform(get("/api/v1/users/"+user.id()+"/sessions").header("Authorization","Bearer "+adminToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items[0].active").value(false));
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+adminToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(1)).andExpect(jsonPath("$.users[0].username").value("admin.one"));
        assertThat(metrics.find("auth_active_sessions").gauge().value()).isEqualTo(1);
        assertThat(metrics.find("auth_online_users").gauge().value()).isEqualTo(1);
        assertThat(db.queryForMap("SELECT absolute_expires_at,last_refresh_at,last_seen_at,last_activity_at FROM sessions WHERE id=?",login.sessionId())).isEqualTo(before);
        assertThat(rows("access_tokens")).isEqualTo(accessBefore);assertThat(rows("refresh_tokens")).isEqualTo(refreshBefore);
        assertThat(db.queryForObject("SELECT used_at FROM refresh_tokens WHERE token_hash=?",Timestamp.class,secrets.hash(login.refresh()))).isNull();
    }
    @Test void expiredRefreshCredentialCannotRotateButDoesNotRevokeAnUnexpiredAccess() throws Exception {
        create("credential.viewer",Role.VIEWER,List.of());var login=ordinary("credential.viewer");String csrf=sessionCsrf(login.refresh());
        db.update("UPDATE refresh_tokens SET expires_at=now() WHERE token_hash=?",secrets.hash(login.refresh()));
        long refreshBefore=rows("refresh_tokens"),accessBefore=rows("access_tokens");
        mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("SESSION_REVOKED"));
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isOk());
        assertThat(db.queryForObject("SELECT used_at FROM refresh_tokens WHERE token_hash=?",Timestamp.class,secrets.hash(login.refresh()))).isNull();
        assertThat(rows("refresh_tokens")).isEqualTo(refreshBefore);assertThat(rows("access_tokens")).isEqualTo(accessBefore);
    }
    @Test void successiveHttpRefreshesAdvanceIdleTimeWithoutExtendingAbsoluteExpiryOrPresence() throws Exception {
        create("bounded.editor",Role.EDITOR,List.of());var login=ordinary("bounded.editor");
        db.update("UPDATE sessions SET absolute_expires_at=now()+interval '2 minutes',last_refresh_at=now()-interval '1 minute',last_seen_at=now()-interval '30 seconds' WHERE id=?",login.sessionId());
        var before=db.queryForMap("SELECT absolute_expires_at,last_refresh_at,last_seen_at,last_activity_at FROM sessions WHERE id=?",login.sessionId());
        var family=db.queryForObject("SELECT family_id FROM refresh_tokens WHERE token_hash=?",UUID.class,secrets.hash(login.refresh()));
        String refresh=login.refresh();UUID previousJti=tokens.verify(login.accessToken(),false).jti();
        Timestamp lastRefresh=(Timestamp)before.get("last_refresh_at");
        for(int i=0;i<3;i++) {
            String csrf=sessionCsrf(refresh);byte[] oldHash=secrets.hash(refresh);
            var response=mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                    .cookie(new Cookie("lexo_refresh",refresh),new Cookie("XSRF-TOKEN",csrf)))
                    .andExpect(status().isOk()).andReturn().getResponse();
            var claims=tokens.verify(json.readTree(response.getContentAsString()).get("accessToken").asText(),false);
            assertThat(claims.sid()).isEqualTo(login.sessionId());assertThat(claims.jti()).isNotEqualTo(previousJti);previousJti=claims.jti();
            refresh=response.getCookie("lexo_refresh").getValue();
            var replacement=db.queryForMap("SELECT id,family_id,expires_at FROM refresh_tokens WHERE token_hash=?",secrets.hash(refresh));
            assertThat(replacement.get("family_id")).isEqualTo(family);assertThat(replacement.get("expires_at")).isEqualTo(before.get("absolute_expires_at"));
            assertThat(db.queryForObject("SELECT replaced_by FROM refresh_tokens WHERE token_hash=?",UUID.class,oldHash)).isEqualTo(replacement.get("id"));
            assertThat(db.queryForObject("SELECT used_at FROM refresh_tokens WHERE token_hash=?",Timestamp.class,oldHash)).isNotNull();
            var after=db.queryForMap("SELECT absolute_expires_at,last_refresh_at,last_seen_at,last_activity_at FROM sessions WHERE id=?",login.sessionId());
            assertThat(after.get("absolute_expires_at")).isEqualTo(before.get("absolute_expires_at"));assertThat(after.get("last_seen_at")).isEqualTo(before.get("last_seen_at"));
            assertThat((Timestamp)after.get("last_refresh_at")).isAfter(lastRefresh);lastRefresh=(Timestamp)after.get("last_refresh_at");
        }
    }
    @Test void A34_A36_threeHeartbeatsAreScopedThrottledAndDoNotExtendSessionExpiry() throws Exception {
        create("online.viewer",Role.VIEWER,List.of());var one=ordinary("online.viewer");var two=auth.login("online.viewer",NEXT,"127.0.0.2","test");
        var other=db.queryForMap("SELECT last_seen_at,last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",two.sessionId());
        var original=db.queryForMap("SELECT last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",one.sessionId());
        for(int i=0;i<3;i++) {
            // Controlled fixture age verifies the 15s gate without a 30s test delay.
            db.update("UPDATE sessions SET last_seen_at=now()-interval '16 seconds' WHERE id=?",one.sessionId());
            Timestamp aged=db.queryForObject("SELECT last_seen_at FROM sessions WHERE id=?",Timestamp.class,one.sessionId());
            mvc.perform(post("/api/v1/presence/heartbeat").header("Authorization","Bearer "+one.accessToken())).andExpect(status().isNoContent());
            Timestamp seen=db.queryForObject("SELECT last_seen_at FROM sessions WHERE id=?",Timestamp.class,one.sessionId());
            assertThat(seen).isAfter(aged);
            mvc.perform(post("/api/v1/presence/heartbeat").header("Authorization","Bearer "+one.accessToken())).andExpect(status().isNoContent());
            assertThat(db.queryForObject("SELECT last_seen_at FROM sessions WHERE id=?",Timestamp.class,one.sessionId())).isEqualTo(seen);
            assertThat(db.queryForMap("SELECT last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",one.sessionId())).isEqualTo(original);
            assertThat(db.queryForMap("SELECT last_seen_at,last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",two.sessionId())).isEqualTo(other);
        }
        var online=mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+one.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2)).andReturn().getResponse();
        var viewer=json.readTree(online.getContentAsString()).get("users").get(1);
        assertThat(viewer.get("username").asText()).isEqualTo("online.viewer");assertThat(viewer.size()).isEqualTo(4);
        assertThat(viewer.get("displayName").asText()).isEqualTo("online.viewer");assertThat(viewer.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(viewer.has("userId")).isTrue();
        mvc.perform(post("/api/v1/auth/logout").header("Authorization","Bearer "+one.accessToken())).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+two.accessToken())).andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2));
        String csrf=sessionCsrf(two.refresh());
        mvc.perform(post("/api/v1/auth/logout").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",two.refresh()),new Cookie("XSRF-TOKEN",csrf))).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+adminToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(1));
    }
    @Test void idleUserRemainsVisibleAndPollingDoesNotRestoreAStaleHeartbeat() throws Exception {
        create("stale.viewer",Role.VIEWER,List.of());var login=ordinary("stale.viewer");
        db.update("UPDATE sessions SET last_seen_at=now()-interval '91 seconds' WHERE id=?",login.sessionId());
        Timestamp before=db.queryForObject("SELECT last_seen_at FROM sessions WHERE id=?",Timestamp.class,login.sessionId());
        for(int i=0;i<2;i++) mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2)).andExpect(jsonPath("$.users[1].username").value("stale.viewer"))
                .andExpect(jsonPath("$.users[1].status").value("IDLE"));
        assertThat(db.queryForObject("SELECT last_seen_at FROM sessions WHERE id=?",Timestamp.class,login.sessionId())).isEqualTo(before);
        mvc.perform(post("/api/v1/presence/heartbeat").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2)).andExpect(jsonPath("$.users[1].status").value("ACTIVE"));
    }
    @Test void cookieLogoutWithRefererFallbackIsIdempotentAndClearsRefreshCookie() throws Exception {
        var user=create("logout.viewer",Role.VIEWER,List.of());var login=ordinary("logout.viewer");String csrf=sessionCsrf(login.refresh());
        for(int i=0;i<2;i++) mvc.perform(post("/api/v1/auth/logout").header("Referer","http://localhost:3000/settings").header("Sec-Fetch-Site","same-site")
                .header("X-CSRF-Token",csrf).cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf)))
                .andExpect(status().isNoContent()).andExpect(cookie().maxAge("lexo_refresh",0));
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE actor_user_id=? AND event_type='LOGOUT'",Long.class,user.id())).isEqualTo(1);
        assertThat(db.queryForObject("SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE token_hash=?",Boolean.class,secrets.hash(login.refresh()))).isTrue();
    }
    private String presenceStatus(String bearer,UUID user) throws Exception {
        var response=mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+bearer))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control","no-store")).andReturn().getResponse();
        for(var person:json.readTree(response.getContentAsString()).get("users"))
            if(person.get("userId").asText().equals(user.toString())) return person.get("status").asText();
        return "ABSENT";
    }
    private void idleActivity(UUID sid) {
        db.update("UPDATE sessions SET last_activity_at=now()-(? * interval '1 second') WHERE id=?",presenceSettings.idleAfterSeconds()+1,sid);
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(Role.class)
    void globalPresenceIncludesEveryRoleWithoutGrantsAndExposesOnlyIconFields(Role role) throws Exception {
        var user=create("presence.user",role,List.of());users.patch(admin,user.id(),user.version(),Map.of("displayName","Visible collaborator","email","private@example.org"),"presence-test");
        var login=ordinary(user.username());
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2)).andExpect(jsonPath("$.asOf").isString())
                .andExpect(jsonPath("$.users[1].username").value(user.username())).andExpect(jsonPath("$.users[1].displayName").value("Visible collaborator"))
                .andExpect(jsonPath("$.users[1].status").value("ACTIVE"));
        var response=mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andReturn().getResponse();
        for(var person:json.readTree(response.getContentAsString()).get("users")) {
            Set<String> fields=new HashSet<>();person.properties().forEach(entry->fields.add(entry.getKey()));
            assertThat(fields).containsExactlyInAnyOrder("userId","username","displayName","status");
        }
        assertThat(repository.resources(user.id(),false)).isEmpty();
    }
    @Test void heartbeatAndPollingKeepIdleIconVisibleWithoutClaimingHumanActivity() throws Exception {
        var user=create("idle.viewer",Role.VIEWER,List.of());var login=ordinary(user.username());idleActivity(login.sessionId());
        db.update("UPDATE sessions SET last_seen_at=now()-interval '16 seconds' WHERE id=?",login.sessionId());
        var before=db.queryForMap("SELECT last_activity_at,last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",login.sessionId());
        assertThat(presenceStatus(login.accessToken(),user.id())).isEqualTo("IDLE");
        mvc.perform(post("/api/v1/presence/heartbeat").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        for(int i=0;i<2;i++) assertThat(presenceStatus(login.accessToken(),user.id())).isEqualTo("IDLE");
        assertThat(db.queryForMap("SELECT last_activity_at,last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",login.sessionId())).isEqualTo(before);
        assertThat(metrics.find("auth_online_users").gauge().value()).isEqualTo(2);
        mvc.perform(post("/api/v1/presence/activity").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        assertThat(presenceStatus(login.accessToken(),user.id())).isEqualTo("ACTIVE");
        var after=db.queryForMap("SELECT last_activity_at,last_seen_at,last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",login.sessionId());
        assertThat(after.get("last_refresh_at")).isEqualTo(before.get("last_refresh_at"));assertThat(after.get("absolute_expires_at")).isEqualTo(before.get("absolute_expires_at"));
        assertThat((Timestamp)after.get("last_activity_at")).isAfter((Timestamp)before.get("last_activity_at"));
        mvc.perform(post("/api/v1/presence/activity").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        assertThat(db.queryForMap("SELECT last_activity_at,last_seen_at,last_refresh_at,absolute_expires_at FROM sessions WHERE id=?",login.sessionId())).isEqualTo(after);
    }
    @Test void presenceSignalsMustBelongToTheSameSessionAndAggregateWithoutDuplicates() throws Exception {
        var user=create("multi.viewer",Role.VIEWER,List.of());var first=ordinary(user.username());var second=auth.login(user.username(),NEXT,"127.0.0.2","test");
        idleActivity(first.sessionId());db.update("UPDATE sessions SET last_seen_at=now()-(? * interval '1 second') WHERE id=?",authSettings.presenceOnlineWindowSeconds()+1,second.sessionId());
        assertThat(presenceStatus(first.accessToken(),user.id())).isEqualTo("IDLE");
        mvc.perform(post("/api/v1/presence/activity").header("Authorization","Bearer "+first.accessToken())).andExpect(status().isNoContent());
        assertThat(presenceStatus(second.accessToken(),user.id())).isEqualTo("ACTIVE");
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+second.accessToken())).andExpect(status().isOk()).andExpect(jsonPath("$.count").value(2));
        mvc.perform(post("/api/v1/auth/logout").header("Authorization","Bearer "+first.accessToken())).andExpect(status().isNoContent());
        assertThat(presenceStatus(second.accessToken(),user.id())).isEqualTo("IDLE");
        mvc.perform(post("/api/v1/auth/logout").header("Authorization","Bearer "+second.accessToken())).andExpect(status().isNoContent());
        assertThat(presenceStatus(adminToken(),user.id())).isEqualTo("ABSENT");
    }
    @Test void activityCannotUpdateAnotherUserOrAnotherSessionViaRequestBody() throws Exception {
        var user=create("scoped.viewer",Role.VIEWER,List.of());var first=ordinary(user.username());var second=auth.login(user.username(),NEXT,"127.0.0.2","test");
        idleActivity(first.sessionId());idleActivity(second.sessionId());
        var other=db.queryForMap("SELECT last_activity_at,last_seen_at FROM sessions WHERE id=?",second.sessionId());
        var administrator=db.queryForMap("SELECT last_activity_at,last_seen_at FROM sessions WHERE id=?",admin.claims().sid());
        mvc.perform(post("/api/v1/presence/activity").header("Authorization","Bearer "+first.accessToken()).contentType("application/json")
                .content(json.writeValueAsString(Map.of("userId",admin.user().id(),"sessionId",second.sessionId())))).andExpect(status().isNoContent());
        assertThat(db.queryForMap("SELECT last_activity_at,last_seen_at FROM sessions WHERE id=?",second.sessionId())).isEqualTo(other);
        assertThat(db.queryForMap("SELECT last_activity_at,last_seen_at FROM sessions WHERE id=?",admin.claims().sid())).isEqualTo(administrator);
        assertThat(presenceStatus(first.accessToken(),user.id())).isEqualTo("ACTIVE");
    }
    @Test void refreshDoesNotRestoreAnIdleUserToActive() throws Exception {
        var user=create("refresh.viewer",Role.VIEWER,List.of());var login=ordinary(user.username());idleActivity(login.sessionId());
        Timestamp before=db.queryForObject("SELECT last_activity_at FROM sessions WHERE id=?",Timestamp.class,login.sessionId());
        var renewed=auth.refresh(login.refresh(),"presence-test");
        assertThat(presenceStatus(renewed.accessToken(),user.id())).isEqualTo("IDLE");
        assertThat(db.queryForObject("SELECT last_activity_at FROM sessions WHERE id=?",Timestamp.class,login.sessionId())).isEqualTo(before);
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"logout","reset","disable","delete","absolute","idle"})
    void idleIconsDisappearOnlyWhenTheLastValidSessionEnds(String action) throws Exception {
        var user=create("removed.viewer",Role.VIEWER,List.of());var login=ordinary(user.username());idleActivity(login.sessionId());
        assertThat(presenceStatus(adminToken(),user.id())).isEqualTo("IDLE");
        switch(action) {
            case "logout" -> mvc.perform(post("/api/v1/auth/logout").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
            case "reset" -> mvc.perform(post("/api/v1/users/"+user.id()+"/password-reset").header("Authorization","Bearer "+adminToken())
                    .contentType("application/json").content(json.writeValueAsString(Map.of("temporaryPassword",TEMP)))).andExpect(status().isNoContent());
            case "disable" -> mvc.perform(patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+adminToken())
                    .header("If-Match","\""+users.view(user.id()).version()+"\"").contentType("application/json").content("{\"state\":\"DISABLED\"}" )).andExpect(status().isOk());
            case "delete" -> mvc.perform(delete("/api/v1/users/"+user.id()).header("Authorization","Bearer "+adminToken())).andExpect(status().isNoContent());
            case "absolute" -> db.update("UPDATE sessions SET absolute_expires_at=now() WHERE id=?",login.sessionId());
            case "idle" -> db.update("UPDATE sessions SET last_refresh_at=now()-(? * interval '1 second') WHERE id=?",authSettings.refreshIdleTtlSeconds(),login.sessionId());
        }
        assertThat(presenceStatus(adminToken(),user.id())).isEqualTo("ABSENT");
        assertThat(metrics.find("auth_online_users").gauge().value()).isEqualTo(1);
        mvc.perform(post("/api/v1/presence/activity").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
    }
    @Test void activityAndPresenceRequireOrdinaryUserBearerIncludingForViewer() throws Exception {
        create("setup.viewer",Role.VIEWER,List.of());var setup=auth.login("setup.viewer",TEMP,"127.0.0.1","test");
        for(String path:List.of("/api/v1/presence/activity","/api/v1/presence/online")) {
            var request=path.endsWith("online")?get(path):post(path);
            mvc.perform(request).andExpect(status().isUnauthorized());
            request=path.endsWith("online")?get(path):post(path);
            mvc.perform(request.header("Authorization","Bearer "+setup.passwordChangeToken())).andExpect(status().isUnauthorized());
            request=path.endsWith("online")?get(path):post(path);
            mvc.perform(request.header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE))).andExpect(status().isForbidden());
        }
    }
    @Test void disabledWebInstallationCannotCreateUserButLocalBootstrapStillWorks() throws Exception {
        db.execute("TRUNCATE users,audit_events,security_events,request_limits,login_attempts CASCADE");
        db.update("INSERT INTO installation_state(id) VALUES(true)");
        mvc.perform(get("/api/v1/auth/installation/status")).andExpect(status().isOk())
                .andExpect(content().json("{\"installationRequired\":false}"));
        var response=mvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn().getResponse();
        String csrf=json.readTree(response.getContentAsString()).get("csrfToken").asText();
        mvc.perform(post("/api/v1/auth/installation/administrator").header("Origin","http://localhost:3000")
                .header("X-CSRF-Token",csrf).cookie(new Cookie("XSRF-TOKEN",csrf))
                .header("X-LexO-Installation-Token","A".repeat(43)).contentType("application/json")
                .content(json.writeValueAsString(Map.of("username","web.admin","password",TEMP))))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INSTALLATION_COMPLETED"));
        assertThat(db.queryForObject("SELECT count(*) FROM users",Integer.class)).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events",Integer.class)).isZero();
        assertThat(db.queryForObject("SELECT completed_at IS NULL AND token_hash IS NULL FROM installation_state",Boolean.class)).isTrue();
        assertThat(bootstrap.create("local.admin",TEMP)).isTrue();
        assertThat(db.queryForObject("SELECT completed_at IS NOT NULL FROM installation_state",Boolean.class)).isTrue();
    }
    @Test void bootstrapCanStartWithoutHttpServer() {
        var values=new HashMap<String,Object>();
        values.put("spring.profiles.active","test");
        values.put("spring.datasource.url",db.getDataSource() instanceof com.zaxxer.hikari.HikariDataSource source?source.getJdbcUrl():System.getenv("TEST_DB_URL"));
        values.put("spring.datasource.username",db.getDataSource() instanceof com.zaxxer.hikari.HikariDataSource source?source.getUsername():System.getenv("TEST_DB_USERNAME"));
        values.put("spring.datasource.password",db.getDataSource() instanceof com.zaxxer.hikari.HikariDataSource source?source.getPassword():"");
        values.put("lexo.issuer","http://localhost:8081");values.put("lexo.audience","lexo-server");values.put("lexo.private-key-file",TestKeys.PRIVATE.toString());
        values.put("lexo.security.state-key-file",TestKeys.STATE.toString());
        values.put("lexo.active-kid","test-key");values.put("lexo.service-key-file",TestKeys.SERVICE.toString());
        values.put("lexo.allowed-origins","http://localhost:3000");values.put("lexo.cookie-secure",false);
        // Command-line property source overrides env placeholders in application.yaml.
        String[] args=values.entrySet().stream().map(e->"--"+e.getKey()+"="+e.getValue()).toArray(String[]::new);
        var app=new org.springframework.boot.SpringApplication(LexoAuthApplication.class);app.setWebApplicationType(org.springframework.boot.WebApplicationType.NONE);
        try(var context=app.run(args)) {
            assertThat(context.getBean(BootstrapAdmin.class).create("repeated.admin",TEMP)).isFalse();
        }
    }
    @Test void publicBodyLimitIsEnforced() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType("application/json").content(" ".repeat(32769)))
                .andExpect(status().is(413)).andExpect(jsonPath("$.code").value("REQUEST_TOO_LARGE"));
    }
    @Test void earlyOversizedBodiesAreAuditedOnceWithoutCredentialsOrMutations() throws Exception {
        long usersBefore=rows("users"),sessionsBefore=rows("sessions");
        String secret="never-store-body-credential";
        mvc.perform(post("/api/v1/auth/login").header("X-Request-ID","early-body-test")
                .contentType("application/json").content(secret+" ".repeat(32768)))
                .andExpect(status().is(413)).andExpect(jsonPath("$.requestId").value("early-body-test"))
                .andExpect(header().string("X-Request-ID","early-body-test"));
        var event=db.queryForMap("SELECT * FROM security_events WHERE request_id='early-body-test'");
        assertThat(event.get("type")).isEqualTo("REQUEST_REJECTED");
        assertThat(event.get("reason_code")).isEqualTo("REQUEST_TOO_LARGE");
        assertThat(event.get("actor_user_id")).isNull();
        assertThat(json.writeValueAsString(event)).doesNotContain(secret,"127.0.0.1");
        assertThat(rows("users")).isEqualTo(usersBefore);assertThat(rows("sessions")).isEqualTo(sessionsBefore);
    }
    @Test void corsDeniedOriginReturnsProblemAndOneSanitizedSecurityEvent() throws Exception {
        String origin="https://untrusted.invalid/credential-hidden-in-url";
        mvc.perform(options("/api/v1/auth/login").header("Origin",origin).header("Access-Control-Request-Method","POST")
                .header("X-Request-ID","cors-denied-test"))
                .andExpect(status().isForbidden()).andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.code").value("ORIGIN_FORBIDDEN"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        var event=db.queryForMap("SELECT * FROM security_events WHERE request_id='cors-denied-test'");
        assertThat(event.get("type")).isEqualTo("CORS_REJECTED");
        assertThat(json.writeValueAsString(event)).doesNotContain(origin,"credential-hidden");
    }
    @Test void corsAllowedPreflightDoesNotRequireJwtOrProduceDenialAudit() throws Exception {
        mvc.perform(options("/api/v1/users").header("Origin","http://localhost:3000").header("Access-Control-Request-Method","POST")
                .header("Access-Control-Request-Headers","Authorization,Content-Type,If-Match").header("X-Request-ID","cors-allowed-test"))
                .andExpect(status().isOk()).andExpect(header().string("Access-Control-Allow-Origin","http://localhost:3000"))
                .andExpect(header().string("Access-Control-Allow-Credentials","true"));
        assertThat(db.queryForObject("SELECT count(*) FROM security_events WHERE request_id='cors-allowed-test'",Integer.class)).isZero();
    }
    @Test void corsForbidsServiceHeaderAndUnsupportedMethodOnPublicApi() throws Exception {
        for(var item:List.of(Map.entry("POST","X-LexO-Service-Key"),Map.entry("PUT","Authorization"))) {
            mvc.perform(options("/api/v1/users").header("Origin","http://localhost:3000").header("Access-Control-Request-Method",item.getKey())
                    .header("Access-Control-Request-Headers",item.getValue()))
                    .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("ORIGIN_FORBIDDEN"));
        }
    }
    @Test void internalPreflightRejectsBrowserEvenFromAllowedOrigin() throws Exception {
        mvc.perform(options("/api/v1/internal/resources/sync/start").header("Origin","http://localhost:3000")
                .header("Access-Control-Request-Method","POST").header("X-Request-ID","internal-preflight-test"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_SERVICE_KEY"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        assertThat(db.queryForObject("SELECT type FROM security_events WHERE request_id='internal-preflight-test'",String.class)).isEqualTo("SERVICE_KEY_REJECTED");
    }
    @Test void malformedOriginIsRejectedWithSanitizedProblem() throws Exception {
        mvc.perform(options("/api/v1/auth/login").header("Origin","http://[invalid-host").header("Access-Control-Request-Method","POST"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("ORIGIN_FORBIDDEN"));
    }
    @Test void corsDeniedActualRequestCannotChangeProfile() throws Exception {
        String before=users.view(admin.user().id()).displayName();
        mvc.perform(patch("/api/v1/users/"+admin.user().id()).header("Authorization","Bearer "+adminToken())
                .header("Origin","https://untrusted.invalid").header("If-Match","\""+users.view(admin.user().id()).version()+"\"")
                .contentType("application/json").content("{\"displayName\":\"must not be saved\"}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("ORIGIN_FORBIDDEN"));
        assertThat(users.view(admin.user().id()).displayName()).isEqualTo(before);
        assertThat(identity.authenticate(adminToken(),false).user().id()).isEqualTo(admin.user().id());
    }
    @Test void expectedFrameworkErrorsKeepTheirStatusAndProblemContract() throws Exception {
        mvc.perform(get("/api/v1/auth/login"))
                .andExpect(status().isMethodNotAllowed()).andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));
        mvc.perform(post("/api/v1/auth/login").contentType("text/plain").content("credential-do-not-echo"))
                .andExpect(status().isUnsupportedMediaType()).andExpect(jsonPath("$.code").value("UNSUPPORTED_MEDIA_TYPE"));
        mvc.perform(post("/api/v1/auth/login").contentType("application/json").content("{invalid-json-with-credential"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
    @Test void firewallRejectsUnsafePathWithProblemAndSanitizedAudit() throws Exception {
        mvc.perform(get("/api/v1/auth/me;secret=never-log-this-path").header("X-Request-ID","firewall-test"))
                .andExpect(status().isBadRequest()).andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        var event=db.queryForMap("SELECT * FROM security_events WHERE request_id='firewall-test'");
        assertThat(event.get("reason_code")).isEqualTo("INVALID_REQUEST");
        assertThat(json.writeValueAsString(event)).doesNotContain("never-log-this-path");
    }
    private CatalogService.Root root(String uri) { return new CatalogService.Root(uri,CatalogService.Kind.LEXICON,uri); }
    private AuditIngestion.Event event(UserView actor,UUID sid,UUID id,Instant at,List<String> owners,String changes) {
        if("{}".equals(changes)) changes="{\"predicates\":[\"http://www.w3.org/2000/01/rdf-schema#label\"]}";
        return new AuditIngestion.Event(id,at,actor.id(),actor.username(),sid,AuditIngestion.EventType.UPDATE,AuditIngestion.Result.COMMITTED,
                "LEXO_SERVER","https://example.org/entry/1",owners,UUID.randomUUID(),"rdf-operation",json.readTree(changes),null);
    }
    private AuditIngestion.Event changes(AuditIngestion.Event e,String change) {
        return new AuditIngestion.Event(e.eventId(),e.occurredAt(),e.actorUserId(),e.actorUsername(),e.sessionId(),e.eventType(),e.result(),
                e.source(),e.resourceUri(),e.ownerUris(),e.operationId(),e.requestId(),json.readTree(change),e.details());
    }
    private AuditIngestion.Receipt ingest(AuditIngestion.Event... events) { return ingestion.ingest(new AuditIngestion.Batch(List.of(events)),"ingest-test"); }
    @Test void A40_syncStagingChangesCatalogOnlyAtCompletion() {
        String absent=ROOT+"/absent";catalog.upsert(List.of(root(ROOT),root(absent)),"test");UUID id=UUID.randomUUID();
        assertThat(sync.start(id).status()).isEqualTo("OPEN");assertThat(sync.start(id).status()).isEqualTo("OPEN");
        assertThat(sync.batch(id,List.of(root(ROOT))).upserted()).isEqualTo(1);
        assertThat(sync.batch(id,List.of(root(ROOT))).upserted()).isZero();
        assertThat(db.queryForObject("SELECT active FROM resource_catalog WHERE uri=?",Boolean.class,absent)).isTrue();
        assertThat(sync.complete(id,"test").deactivated()).isEqualTo(1);
        assertThat(db.queryForObject("SELECT active FROM resource_catalog WHERE uri=?",Boolean.class,absent)).isFalse();
        assertThat(sync.complete(id,"test").upserted()).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE details->>'operation'='SYNC_COMPLETED'",Integer.class)).isEqualTo(1);
    }
    @Test void syncTimeoutIsPersistedWithoutCatalogChanges() {
        catalog.upsert(List.of(root(ROOT)),"test");UUID id=UUID.randomUUID();sync.start(id);
        db.update("UPDATE resource_sync_runs SET started_at=now()-interval '2 hours' WHERE sync_id=?",id);
        assertThatThrownBy(()->sync.complete(id,"test")).hasMessage("RESOURCE_SYNC_ABORTED");
        assertThat(db.queryForObject("SELECT status FROM resource_sync_runs WHERE sync_id=?",String.class,id)).isEqualTo("ABORTED");
        assertThat(db.queryForObject("SELECT active FROM resource_catalog WHERE uri=?",Boolean.class,ROOT)).isTrue();
        assertThat(sync.start(UUID.randomUUID()).status()).isEqualTo("OPEN");
    }
    @Test void syncConflictingBatchRollsBackAndSecondOpenRunRejected() {
        UUID id=UUID.randomUUID();sync.start(id);sync.batch(id,List.of(root(ROOT)));
        assertThatThrownBy(()->sync.start(UUID.randomUUID())).hasMessage("RESOURCE_SYNC_IN_PROGRESS");
        assertThatThrownBy(()->sync.batch(id,List.of(root(ROOT+"/new"),new CatalogService.Root(ROOT,CatalogService.Kind.DICTIONARY,"different"))))
                .hasMessage("RESOURCE_SYNC_CONFLICT");
        assertThat(db.queryForObject("SELECT count(*) FROM resource_sync_items WHERE sync_id=?",Integer.class,id)).isEqualTo(1);
        sync.complete(id,"test");assertThatThrownBy(()->sync.batch(id,List.of(root(ROOT)))).hasMessage("RESOURCE_SYNC_CLOSED");
    }
    @Test void syncPreservesIncrementalChangesAfterEnumerationStarted() {
        String deleted=ROOT+"/deleted",newRoot=ROOT+"/new",absent=ROOT+"/absent";
        catalog.upsert(List.of(root(ROOT),root(deleted),root(absent)),"test");UUID id=UUID.randomUUID();sync.start(id);
        sync.batch(id,List.of(root(ROOT),root(deleted)));
        catalog.upsert(List.of(new CatalogService.Root(ROOT,CatalogService.Kind.LEXICON,"new label"),root(newRoot)),"test");
        catalog.deactivate(List.of(deleted),"test");sync.complete(id,"test");
        assertThat(db.queryForObject("SELECT label FROM resource_catalog WHERE uri=?",String.class,ROOT)).isEqualTo("new label");
        assertThat(db.queryForObject("SELECT active FROM resource_catalog WHERE uri=?",Boolean.class,newRoot)).isTrue();
        assertThat(db.queryForObject("SELECT active FROM resource_catalog WHERE uri=?",Boolean.class,deleted)).isFalse();
        assertThat(db.queryForObject("SELECT active FROM resource_catalog WHERE uri=?",Boolean.class,absent)).isFalse();
    }
    @Test void concurrentSyncCompletionIsIdempotent() throws Exception {
        UUID id=UUID.randomUUID();sync.start(id);sync.batch(id,List.of(root(ROOT)));
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);Callable<Integer> complete=()->{barrier.await();return sync.complete(id,"test").upserted();};
            var first=executor.submit(complete);var second=executor.submit(complete);
            assertThat(first.get(15,TimeUnit.SECONDS)+second.get(15,TimeUnit.SECONDS)).isEqualTo(1);
        }
    }
    @Test void adminSessionRevokeIsSelectiveAndIdempotent() throws Exception {
        var user=create("managed.editor",Role.EDITOR,List.of());var one=ordinary(user.username());var two=auth.login(user.username(),NEXT,"127.0.0.2","test");
        String adminBearer=auth.login("admin.one",NEXT,"127.0.0.1","test").accessToken();
        var response=mvc.perform(get("/api/v1/users/"+user.id()+"/sessions").header("Authorization","Bearer "+adminBearer)).andExpect(status().isOk()).andReturn().getResponse();
        assertThat(response.getContentAsString()).doesNotContain("tokenHash","accessToken","refreshToken","password");
        assertThat(json.readTree(response.getContentAsString()).get("total").asInt()).isEqualTo(2);
        String revoke=json.writeValueAsString(Map.of("sessionId",one.sessionId(),"reason","admin_action"));
        for(int i=0;i<2;i++) mvc.perform(post("/api/v1/users/"+user.id()+"/sessions/revoke").header("Authorization","Bearer "+adminBearer)
                .contentType("application/json").content(revoke)).andExpect(status().isNoContent());
        assertThatThrownBy(()->identity.authenticate(one.accessToken(),false)).hasMessage("SESSION_REVOKED");
        assertThat(identity.authenticate(two.accessToken(),false).user().id()).isEqualTo(user.id());
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='SESSION_REVOKED'",Integer.class)).isEqualTo(1);
    }
    @Test void sessionsCannotBeRevokedAcrossUsersAndRequireExactlyOneSelector() throws Exception {
        var a=create("owner.one",Role.EDITOR,List.of());var login=ordinary(a.username());var b=create("owner.two",Role.VIEWER,List.of());
        assertThatThrownBy(()->sessionAdmin.revoke(admin,b.id(),new SessionAdministration.Revoke(login.sessionId(),null,"admin_action"),"test")).hasMessage("SESSION_NOT_FOUND");
        assertThatThrownBy(()->sessionAdmin.revoke(admin,a.id(),new SessionAdministration.Revoke(login.sessionId(),true,"admin_action"),"test")).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(()->sessionAdmin.revoke(admin,a.id(),new SessionAdministration.Revoke(null,false,"admin_action"),"test")).hasMessage("INVALID_REQUEST");
        mvc.perform(get("/api/v1/users/"+a.id()+"/sessions").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        assertThat(identity.authenticate(login.accessToken(),false).user().id()).isEqualTo(a.id());
    }
    @Test void A22_revokedPaginationCoversEveryUnexpiredJtiAndSignsCursor() {
        var user=create("revoked.editor",Role.EDITOR,List.of());var login=ordinary(user.username());var refreshed=auth.refresh(login.refresh(),"test");
        auth.refresh(refreshed.refresh(),"test");auth.login(user.username(),NEXT,"127.0.0.2","test");
        sessionAdmin.revoke(admin,user.id(),new SessionAdministration.Revoke(null,true,"admin_action"),"test");
        List<UUID> expected=db.queryForList("SELECT a.jti FROM access_tokens a JOIN sessions s ON s.id=a.session_id WHERE s.user_id=? AND a.revoked_at IS NOT NULL",UUID.class,user.id());
        Set<UUID> seen=new HashSet<>();String cursor=null;SessionAdministration.RevokedPage first;
        do {var page=sessionAdmin.revoked(null,cursor,1);assertThat(page.items()).hasSize(1);assertThat(seen.add(page.items().getFirst().jti())).isTrue();cursor=page.nextCursor();} while(cursor!=null);
        assertThat(seen).containsExactlyInAnyOrderElementsOf(expected);
        first=sessionAdmin.revoked(null,null,1);String signed=first.nextCursor();
        assertThat(sessionAdmin.revoked(null,signed,1)).isEqualTo(sessionAdmin.revoked(null,signed,1));
        assertThatThrownBy(()->sessionAdmin.revoked(null,signed+"x",1)).hasMessage("INVALID_CURSOR");
        assertThat(sessionAdmin.revoked(Instant.now().plusSeconds(600),null,100).items()).isEmpty();
        assertThatThrownBy(()->sessionAdmin.revoked(null,null,1001)).hasMessage("INVALID_REQUEST");
    }
    @Test void L24_ingestCanonicalDuplicatesIncludingOwnerSetOrder() {
        String second=ROOT+"/second";var user=create("audit.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var e=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT,second),"{\"after\":{\"count\":1},\"before\":{\"label\":\"old\"}}");
        assertThat(ingest(e).accepted()).isEqualTo(1);
        var changed=changes(e,"{\"before\":{\"label\":\"old\"},\"after\":{\"count\":1.0}}");
        var reordered=new AuditIngestion.Event(changed.eventId(),changed.occurredAt(),changed.actorUserId(),changed.actorUsername(),changed.sessionId(),changed.eventType(),changed.result(),
                changed.source(),changed.resourceUri(),List.of(second,ROOT),changed.operationId(),changed.requestId(),changed.changes(),changed.details());
        assertThat(ingest(reordered).duplicates()).isEqualTo(1);
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_id=?",Integer.class,e.eventId())).isEqualTo(1);
    }
    @Test void L25_ingestConflictRollsBackWholeBatch() {
        var user=create("conflict.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var existing=event(user,login.sessionId(),new UUID(0,2),Instant.now(),List.of(ROOT),"{\"after\":{\"label\":\"first\"}}");ingest(existing);
        var fresh=event(user,login.sessionId(),new UUID(0,1),Instant.now(),List.of(ROOT),"{}");
        double count=metrics.counter("audit_events_ingested").count();
        assertThatThrownBy(()->ingest(fresh,changes(existing,"{\"after\":{\"label\":\"different\"}}"))).hasMessage("AUDIT_EVENT_CONFLICT");
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_id=?",Integer.class,fresh.eventId())).isZero();
        assertThat(metrics.counter("audit_events_ingested").count()).isEqualTo(count);
        var within=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{}");
        assertThat(ingest(within,within).duplicates()).isEqualTo(1);
    }
    @Test void concurrentIdenticalAuditBatchIsStoredOnce() throws Exception {
        var user=create("concurrent.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var a=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{}");var b=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{}");
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);var first=executor.submit(()->{barrier.await();return ingest(a,b);});var second=executor.submit(()->{barrier.await();return ingest(b,a);});
            var one=first.get(15,TimeUnit.SECONDS);var two=second.get(15,TimeUnit.SECONDS);
            assertThat(one.accepted()+two.accepted()).isEqualTo(2);assertThat(one.duplicates()+two.duplicates()).isEqualTo(2);
        }
    }
    @Test void delayedAuditAcceptsLogicallyDeletedActorAndRevokedSession() {
        var user=create("deleted.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var e=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{}");users.delete(admin,user.id(),"test");
        assertThat(ingest(e).accepted()).isEqualTo(1);
        assertThat(history.read(admin,user.id(),false,new HistoryService.Filters(null,null,"UPDATE",null),null,50).items()).hasSize(1);
    }
    @Test void L29_secretsAreRedactedAndOversizedContentIsTruncated() {
        var user=create("safe.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        String exposed="temporary-secret-that-must-not-persist";
        var secret=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),json.writeValueAsString(Map.of("before",Map.of("password",exposed,"nested",Map.of("jwt",login.accessToken())))));
        ingest(secret);String persisted=db.queryForObject("SELECT changes::text || details::text FROM audit_events WHERE event_id=?",String.class,secret.eventId());
        assertThat(persisted).doesNotContain(exposed,login.accessToken()).contains("REDACTED","contentRedacted");
        var large=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),json.writeValueAsString(Map.of("after",Map.of("label","large text ".repeat(7000)))));
        ingest(large);
        assertThat(db.queryForObject("SELECT octet_length(coalesce(changes::text,''))+octet_length(coalesce(details::text,'')) FROM audit_events WHERE event_id=?",Integer.class,large.eventId())).isLessThanOrEqualTo(65536);
        assertThat(db.queryForObject("SELECT details->>'contentTruncated' FROM audit_events WHERE event_id=?",String.class,large.eventId())).isEqualTo("true");
    }
    @Test void invalidAuditActorOrBatchLeavesNoNewEvents() {
        var user=create("valid.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var good=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{}");
        var bad=new AuditIngestion.Event(UUID.randomUUID(),good.occurredAt(),UUID.randomUUID(),good.actorUsername(),good.sessionId(),good.eventType(),good.result(),good.source(),good.resourceUri(),good.ownerUris(),good.operationId(),good.requestId(),good.changes(),null);
        assertThatThrownBy(()->ingest(good,bad)).hasMessage("INVALID_AUDIT_EVENT");
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE source='LEXO_SERVER'",Integer.class)).isZero();
        assertThatThrownBy(()->ingestion.ingest(new AuditIngestion.Batch(Collections.nCopies(101,good)),"test")).hasMessage("INVALID_AUDIT_BATCH");
    }
    @Test void L27_historyRechecksAllCurrentReadGrants() {
        String second=ROOT+"/second";catalog.upsert(List.of(root(ROOT),root(second)),"test");
        var user=create("history.editor",Role.EDITOR,List.of(ROOT,second));var login=ordinary(user.username());var p=identity.authenticate(login.accessToken(),false);
        var e=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT,second),"{\"before\":{\"label\":\"private old value\"},\"after\":{\"label\":\"private new value\"}}");ingest(e);
        var filters=new HistoryService.Filters(null,null,"UPDATE",null);
        assertThat(history.read(p,user.id(),false,filters,null,50).items().getFirst()).containsKey("changes");
        users.grants(admin,user.id(),List.of(second),true,"test");
        var redacted=history.read(p,user.id(),false,filters,null,50).items().getFirst();
        assertThat(redacted).doesNotContainKeys("changes","details","payloadHash");assertThat(redacted.get("resourceUri")).isEqualTo(e.resourceUri());
        assertThat(redacted.get("detailsRedacted")).isEqualTo(true);
        assertThat(history.read(admin,user.id(),false,filters,null,50).items().getFirst()).containsKey("changes");
    }
    @Test void historyKeysetPaginationIsStableAndCursorBoundToFilters() {
        var user=create("paged.actor",Role.EDITOR,List.of());var login=ordinary(user.username());Instant same=Instant.now().minusSeconds(10);
        Set<UUID> expected=new HashSet<>();for(int i=0;i<5;i++){var e=event(user,login.sessionId(),UUID.randomUUID(),same,List.of(ROOT),"{}");expected.add(e.eventId());ingest(e);}
        var filters=new HistoryService.Filters(null,null,"UPDATE",null);var first=history.read(admin,user.id(),false,filters,null,2);
        assertThat(first.nextCursor()).isNotNull();Set<UUID> seen=new HashSet<>();first.items().forEach(e->seen.add((UUID)e.get("eventId")));
        String cursor=first.nextCursor();
        while(cursor!=null){var page=history.read(admin,user.id(),false,filters,cursor,2);for(var e:page.items())assertThat(seen.add((UUID)e.get("eventId"))).isTrue();cursor=page.nextCursor();}
        assertThat(seen).isEqualTo(expected);
        assertThatThrownBy(()->history.read(admin,user.id(),false,new HistoryService.Filters(null,null,"CREATE",null),first.nextCursor(),2)).hasMessage("INVALID_CURSOR");
        assertThatThrownBy(()->history.read(admin,user.id(),false,filters,first.nextCursor()+"x",2)).hasMessage("INVALID_CURSOR");
    }
    @Test void A37_historyOfOtherUsersAndGlobalAuditAreForbidden() throws Exception {
        var user=create("history.viewer",Role.VIEWER,List.of());var login=ordinary(user.username());
        mvc.perform(get("/api/v1/users/"+admin.user().id()+"/history").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/audit/events").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/me/history").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isOk());
        mvc.perform(patch("/api/v1/audit/events").header("Authorization","Bearer "+login.accessToken()).contentType("application/json").content("{}"))
                .andExpect(status().isForbidden());
    }
    @Test void newInternalEndpointsRequireServiceCredentialAndStrictJson() throws Exception {
        String key=Files.readString(TestKeys.SERVICE);
        mvc.perform(post("/api/v1/internal/resources/sync/start").contentType("application/json").content("{\"syncId\":\""+UUID.randomUUID()+"\"}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/internal/tokens/revoked").header("X-LexO-Service-Key",key)).andExpect(status().isOk());
        mvc.perform(post("/api/v1/internal/authorization/check").header("X-LexO-Service-Key",key).contentType("application/json").content("{\"operation\":\"READ\",\"resourceUris\":[\""+ROOT+"\"]}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/internal/audit-events").header("X-LexO-Service-Key",key).contentType("application/json").content("{\"events\":[],\"userId\":\"spoofed\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/internal/resources/sync/start").header("X-LexO-Service-Key",key).contentType("application/json").content("{\"syncId\":\""+UUID.randomUUID()+"\",\"syncId\":\""+UUID.randomUUID()+"\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/internal/audit-events").header("X-LexO-Service-Key",key).contentType("application/json").content(" ".repeat(1024*1024+1)))
                .andExpect(status().is(413));
    }
    @Test void auditDeduplicationPreservesDecimalPrecision() {
        var user=create("precise.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var e=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{\"after\":{\"score\":1.00000000000000000001}}");
        ingest(e);
        assertThatThrownBy(()->ingest(changes(e,"{\"after\":{\"score\":1.00000000000000000002}}"))).hasMessage("AUDIT_EVENT_CONFLICT");
    }
    @Test void syncAndAuditHistoryHttpContractIsUsable() throws Exception {
        String key=Files.readString(TestKeys.SERVICE);UUID id=UUID.randomUUID();String syncBody=json.writeValueAsString(Map.of("syncId",id));
        mvc.perform(post("/api/v1/internal/resources/sync/start").header("X-LexO-Service-Key",key).contentType("application/json").content(syncBody))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.status").value("OPEN"));
        mvc.perform(post("/api/v1/internal/resources/sync/batch").header("X-LexO-Service-Key",key).contentType("application/json")
                .content(json.writeValueAsString(Map.of("syncId",id,"resources",List.of(root(ROOT)))))).andExpect(status().isOk());
        mvc.perform(post("/api/v1/internal/resources/sync/complete").header("X-LexO-Service-Key",key).contentType("application/json").content(syncBody))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("COMPLETED"));
        var user=create("http.actor",Role.EDITOR,List.of(ROOT));var login=ordinary(user.username());
        var e=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{\"after\":{\"label\":\"updated\"}}");
        mvc.perform(post("/api/v1/internal/audit-events").header("X-LexO-Service-Key",key).contentType("application/json")
                .content(json.writeValueAsString(new AuditIngestion.Batch(List.of(e))))).andExpect(status().isOk()).andExpect(jsonPath("$.accepted").value(1));
        mvc.perform(get("/api/v1/me/history").param("eventType","UPDATE").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items[0].changes.after.label").value("updated")).andExpect(jsonPath("$.nextCursor").doesNotExist());
        String adminBearer=auth.login("admin.one",NEXT,"127.0.0.1","test").accessToken();
        mvc.perform(get("/api/v1/audit/events").param("userId",user.id().toString()).param("eventType","UPDATE").header("Authorization","Bearer "+adminBearer))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items[0].eventId").value(e.eventId().toString()));
    }
    @Test void lockAuditValidatesItsStatusTransition() {
        var user=create("lock.actor",Role.REVIEWER,List.of());var login=ordinary(user.username());var update=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{\"before\":{\"status\":\"working\"},\"after\":{\"status\":\"revised\"}}");
        var lock=new AuditIngestion.Event(update.eventId(),update.occurredAt(),update.actorUserId(),update.actorUsername(),update.sessionId(),AuditIngestion.EventType.LOCK,update.result(),update.source(),update.resourceUri(),update.ownerUris(),update.operationId(),update.requestId(),update.changes(),null);
        assertThatThrownBy(()->ingest(lock)).hasMessage("INVALID_AUDIT_EVENT");
        assertThat(ingest(changes(lock,"{\"before\":{\"status\":\"completed\"},\"after\":{\"status\":\"revised\"}}" )).accepted()).isEqualTo(1);
    }
    @Test void migrationsSupportEmptySchemaAndUpgradeFromV1() {
        for(boolean upgrade:List.of(false,true)) {
            String schema="migration_test_"+UUID.randomUUID().toString().replace("-","");
            var configuration=org.flywaydb.core.Flyway.configure().dataSource(db.getDataSource()).schemas(schema).defaultSchema(schema).cleanDisabled(false);
            var initial=configuration.target(upgrade?org.flywaydb.core.api.MigrationVersion.fromVersion("1"):org.flywaydb.core.api.MigrationVersion.LATEST).load();
            try {
                initial.migrate();
                if(upgrade) {
                    assertThat(db.queryForObject("SELECT count(*) FROM information_schema.columns WHERE table_schema=? AND table_name='resource_catalog' AND column_name='catalog_revision'",Integer.class,schema)).isZero();
                    configuration.target(org.flywaydb.core.api.MigrationVersion.LATEST).load().migrate();
                }
                assertThat(db.queryForObject("SELECT count(*) FROM "+schema+".users",Integer.class)).isZero();
                assertThat(db.queryForObject("SELECT revision FROM "+schema+".catalog_revision WHERE id=1",Long.class)).isZero();
                assertThat(db.queryForObject("SELECT count(*) FROM "+schema+".flyway_schema_history WHERE success AND version='2'",Integer.class)).isEqualTo(1);
                assertThat(db.queryForObject("SELECT count(*) FROM "+schema+".request_limits",Integer.class)).isZero();
                assertThat(db.queryForObject("SELECT count(*) FROM "+schema+".flyway_schema_history WHERE success AND version='3'",Integer.class)).isEqualTo(1);
                assertThat(db.queryForObject("SELECT count(*) FROM "+schema+".flyway_schema_history WHERE success AND version='4'",Integer.class)).isEqualTo(1);
                assertThat(db.queryForObject("SELECT count(*) FROM "+schema+".flyway_schema_history WHERE success AND version='5'",Integer.class)).isEqualTo(1);
            } finally { configuration.target(org.flywaydb.core.api.MigrationVersion.LATEST).load().clean(); }
        }
    }
    @Test void presenceMigrationUpgradesExistingSessionsWithoutInventingRecentHumanActivity() {
        String schema="presence_migration_"+UUID.randomUUID().toString().replace("-","");
        var config=org.flywaydb.core.Flyway.configure().dataSource(db.getDataSource()).schemas(schema).defaultSchema(schema).cleanDisabled(false);
        UUID user=UUID.randomUUID(),sid=UUID.randomUUID();
        try {
            config.target(org.flywaydb.core.api.MigrationVersion.fromVersion("4")).load().migrate();
            db.update("INSERT INTO "+schema+".users(id,username,password_hash,role,state) VALUES(?,?,'migration-fixture','VIEWER','ACTIVE')",user,"migration.viewer");
            db.update("INSERT INTO "+schema+".sessions(id,user_id,created_at,absolute_expires_at,last_seen_at) VALUES(?,?,now()-interval '10 minutes',now()+interval '1 day',now())",sid,user);
            config.target(org.flywaydb.core.api.MigrationVersion.LATEST).load().migrate();
            var row=db.queryForMap("SELECT last_activity_at,created_at,last_seen_at FROM "+schema+".sessions WHERE id=?",sid);
            assertThat(row.get("last_activity_at")).isEqualTo(row.get("created_at"));assertThat(row.get("last_activity_at")).isNotEqualTo(row.get("last_seen_at"));
            UUID next=UUID.randomUUID();db.update("INSERT INTO "+schema+".sessions(id,user_id,absolute_expires_at) VALUES(?,?,now()+interval '1 day')",next,user);
            assertThat(db.queryForObject("SELECT last_activity_at=created_at FROM "+schema+".sessions WHERE id=?",Boolean.class,next)).isTrue();
            assertThat(config.load().migrate().migrationsExecuted).isZero();
        } finally { config.load().clean(); }
    }
    @Test void sessionReasonCannotPersistAnOpaqueCredential() {
        var user=create("safe.reason",Role.VIEWER,List.of());var login=ordinary(user.username());
        sessionAdmin.revoke(admin,user.id(),new SessionAdministration.Revoke(login.sessionId(),null,login.refresh()),"test");
        assertThat(db.queryForObject("SELECT revoked_reason FROM sessions WHERE id=?",String.class,login.sessionId())).isEqualTo("[REDACTED]");
        assertThat(json.writeValueAsString(sessionAdmin.list(admin,user.id(),0,20))).doesNotContain(login.refresh());
    }
    @Test void auditMustIdentifyChangedFieldsAndUseCorrectPrimaryStatusEvent() {
        var user=create("status.actor",Role.EDITOR,List.of());var login=ordinary(user.username());
        var e=event(user,login.sessionId(),UUID.randomUUID(),Instant.now(),List.of(ROOT),"{}");
        assertThatThrownBy(()->ingest(changes(e,"{}"))).hasMessage("INVALID_AUDIT_EVENT");
        var status=new AuditIngestion.Event(e.eventId(),e.occurredAt(),e.actorUserId(),e.actorUsername(),e.sessionId(),AuditIngestion.EventType.STATUS_CHANGE,
                e.result(),e.source(),e.resourceUri(),e.ownerUris(),e.operationId(),e.requestId(),json.readTree("{\"before\":{\"status\":\"completed\"},\"after\":{\"status\":\"revised\"}}"),null);
        assertThatThrownBy(()->ingest(status)).hasMessage("INVALID_AUDIT_EVENT");
        assertThat(ingest(changes(status,"{\"before\":{\"status\":\"working\"},\"after\":{\"status\":\"completed\"}}" )).accepted()).isEqualTo(1);
    }
    @Test void loginBackoffIsProgressiveAndCountsSurviveBlockedRequests() {
        for(int i=0;i<3;i++) assertThatThrownBy(()->auth.login("admin.one","wrong passphrase","192.0.2.50","test")).hasMessage("INVALID_CREDENTIALS");
        assertThatThrownBy(()->auth.login("ADMIN.ONE",NEXT,"192.0.2.50","test")).isInstanceOf(it.cnr.ilc.lexoauth.common.RateLimitException.class);
        String pk=secrets.pseudonym("login","admin.one"),ip=secrets.pseudonym("ip","192.0.2.50");
        assertThat(db.queryForObject("SELECT failed_count FROM login_attempts WHERE principal_key=? AND ip_key=?",Integer.class,pk,ip)).isEqualTo(3);
        db.update("UPDATE login_attempts SET blocked_until=now()-interval '1 second' WHERE principal_key=? AND ip_key=?",pk,ip);
        assertThatThrownBy(()->auth.login("admin.one","wrong passphrase","192.0.2.50","test")).hasMessage("INVALID_CREDENTIALS");
        try { auth.login("admin.one",NEXT,"192.0.2.50","test");fail("Must back off"); }
        catch(it.cnr.ilc.lexoauth.common.RateLimitException ex) { assertThat(ex.retryAfterSeconds()).isBetween(1L,2L); }
        db.update("UPDATE login_attempts SET blocked_until=now()-interval '1 second' WHERE principal_key=? AND ip_key=?",pk,ip);
        assertThatThrownBy(()->auth.login("admin.one","wrong passphrase","192.0.2.50","test")).hasMessage("INVALID_CREDENTIALS");
        try { auth.login("admin.one",NEXT,"192.0.2.50","test");fail("Must block"); }
        catch(it.cnr.ilc.lexoauth.common.RateLimitException ex) { assertThat(ex.retryAfterSeconds()).isBetween(895L,900L); }
        db.update("UPDATE login_attempts SET blocked_until=NULL,window_started_at=now()-interval '16 minutes'");
        assertThat(auth.login("admin.one",NEXT,"192.0.2.50","test").accessToken()).isNotBlank();
    }
    @Test void loginPrincipalAndIpAggregatesPreventRotationBypass() {
        var reduced=new it.cnr.ilc.lexoauth.security.PersistentLimits(db,secrets,
                new it.cnr.ilc.lexoauth.config.SecurityProperties(TestKeys.STATE,19456,2,1,5,5,5,900,900,1,30,60,5,900,120,60),
                new LocalAudit(db,json,new CanonicalJson(json),new AuditSanitizer(json)),transactions,installationSettings);
        var tx=new org.springframework.transaction.support.TransactionTemplate(transactions);
        for(int i=0;i<5;i++) { int n=i;tx.executeWithoutResult(status->reduced.loginFailure(reduced.loginWindow("rotating.user","192.0.2."+(n+1)))); }
        tx.executeWithoutResult(status->assertThat(reduced.loginWindow("rotating.user","198.51.100.1").retryAfter()).isPositive());
        for(int i=0;i<5;i++) { int n=i;tx.executeWithoutResult(status->reduced.loginFailure(reduced.loginWindow("rotating."+n,"192.0.2.99"))); }
        tx.executeWithoutResult(status->assertThat(reduced.loginWindow("another.user","192.0.2.99").retryAfter()).isPositive());
    }
    @Test void independentLimitInstancesSerializeConcurrentAttemptsAndPersist() throws Exception {
        var other=new it.cnr.ilc.lexoauth.security.PersistentLimits(db,secrets,securitySettings,
                new LocalAudit(db,json,new CanonicalJson(json),new AuditSanitizer(json)),transactions,installationSettings);
        try(var executor=Executors.newFixedThreadPool(8)) {
            var barrier=new CyclicBarrier(8);List<Future<String>> pending=new ArrayList<>();
            for(int i=0;i<8;i++) { int n=i;pending.add(executor.submit(()->{
                barrier.await();try { (n%2==0?limits:other).consume("password",admin.user().id().toString(),"192.0.2."+(n+1),admin.user().id(),"concurrent-limit");return "OK"; }
                catch(it.cnr.ilc.lexoauth.common.RateLimitException ex) { return "LIMIT"; }
            })); }
            List<String> results=new ArrayList<>();for(var f:pending) results.add(f.get(15,TimeUnit.SECONDS));
            assertThat(results.stream().filter("OK"::equals).count()).isEqualTo(5);
            assertThat(results.stream().filter("LIMIT"::equals).count()).isEqualTo(3);
        }
        assertThatThrownBy(()->other.consume("password",admin.user().id().toString(),"203.0.113.1",admin.user().id(),"after-recreate")).hasMessage("RATE_LIMITED");
        assertThat(db.queryForObject("SELECT request_count FROM request_limits WHERE scope='password' AND subject_key=?",Integer.class,secrets.pseudonym("rate-subject",admin.user().id().toString()))).isEqualTo(5);
        assertThat(db.queryForObject("SELECT count(*) FROM security_events WHERE type='RATE_LIMITED'",Integer.class)).isEqualTo(4);
    }
    @Test void passwordFailuresConsumeQuotaWithoutChangingPassword() throws Exception {
        for(int i=0;i<5;i++) mvc.perform(post("/api/v1/auth/change-password").header("Authorization","Bearer "+adminToken())
                .contentType("application/json").content(json.writeValueAsString(Map.of("currentPassword","incorrect passphrase","newPassword",TEMP))))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/change-password").header("Authorization","Bearer "+adminToken())
                .contentType("application/json").content(json.writeValueAsString(Map.of("currentPassword",NEXT,"newPassword",TEMP))))
                .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));
        assertThat(auth.login("admin.one",NEXT,"127.0.0.1","test").accessToken()).isNotBlank();
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='PASSWORD_CHANGED'",Integer.class)).isEqualTo(1); // bootstrap setup only
    }
    private String adminToken() {
        return tokensFor(admin.claims().jti());
    }
    private String tokensFor(UUID jti) {
        // Token text is not stored: recreate the signed envelope from registered claims.
        var claims=admin.claims();
        var original=new com.nimbusds.jwt.JWTClaimsSet.Builder().issuer("http://localhost:8081").audience("lexo-server")
                .subject(claims.userId().toString()).jwtID(jti.toString()).claim("sid",claims.sid().toString()).claim("token_use","access")
                .issueTime(db.queryForObject("SELECT issued_at FROM access_tokens WHERE jti=?",Timestamp.class,jti)).notBeforeTime(db.queryForObject("SELECT issued_at FROM access_tokens WHERE jti=?",Timestamp.class,jti)).expirationTime(Date.from(claims.expiresAt())).build();
        var jwt=new com.nimbusds.jwt.SignedJWT(new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.RS256).keyID("test-key").type(new com.nimbusds.jose.JOSEObjectType("at+jwt")).build(),original);
        try {jwt.sign(new com.nimbusds.jose.crypto.RSASSASigner((com.nimbusds.jose.jwk.RSAKey)com.nimbusds.jose.jwk.JWK.parseFromPEMEncodedObjects(Files.readString(TestKeys.PRIVATE))));return jwt.serialize();}
        catch(Exception ex) {throw new IllegalStateException(ex);}
    }
    @Test void adminQuotaDeniesMutationAndExpiresAtWindowBoundary() throws Exception {
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+adminToken())).andExpect(status().isOk());
        db.update("UPDATE request_limits SET request_count=120 WHERE scope='admin'");
        long count=db.queryForObject("SELECT count(*) FROM users",Long.class);
        mvc.perform(post("/api/v1/users").header("Authorization","Bearer "+adminToken()).contentType("application/json")
                .content(json.writeValueAsString(Map.of("username","blocked.new","initialPassword",TEMP,"role","VIEWER"))))
                .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));
        assertThat(db.queryForObject("SELECT count(*) FROM users",Long.class)).isEqualTo(count);
        db.update("UPDATE request_limits SET window_started_at=now()-interval '61 seconds' WHERE scope='admin'");
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+adminToken())).andExpect(status().isOk());
        assertThat(db.queryForObject("SELECT max(request_count) FROM request_limits WHERE scope='admin'",Integer.class)).isEqualTo(1);
    }
    @Test void refreshQuotaPreservesRotationAndReplayStillRevokesWhenThrottled() throws Exception {
        var login=auth.login("admin.one",NEXT,"127.0.0.1","test");
        var csrfReply=mvc.perform(get("/api/v1/auth/csrf").cookie(new Cookie("lexo_refresh",login.refresh()))).andExpect(status().isOk()).andReturn().getResponse();
        String csrf=json.readTree(csrfReply.getContentAsString()).get("csrfToken").asText();
        var first=mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf))).andExpect(status().isOk()).andReturn().getResponse();
        String rotated=first.getCookie("lexo_refresh").getValue(),nextCsrf=json.readTree(first.getContentAsString()).get("csrfToken").asText();
        db.update("UPDATE request_limits SET request_count=30 WHERE scope='refresh'");
        mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",nextCsrf)
                .cookie(new Cookie("lexo_refresh",rotated),new Cookie("XSRF-TOKEN",nextCsrf)))
                .andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));
        assertThat(db.queryForObject("SELECT used_at IS NULL FROM refresh_tokens WHERE token_hash=?",Boolean.class,it.cnr.ilc.lexoauth.security.Secrets.hash(rotated))).isTrue();
        mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("REFRESH_TOKEN_REUSE"));
        assertThatThrownBy(()->identity.authenticate(login.accessToken(),false)).hasMessage("SESSION_REVOKED");
    }
    @Test void malformedRefreshAlsoConsumesIpQuota() {
        for(int i=0;i<30;i++) assertThatThrownBy(()->auth.refresh(null,"invalid-refresh","192.0.2.44")).hasMessage("INVALID_TOKEN");
        assertThatThrownBy(()->auth.refresh("unknown-token","invalid-refresh","192.0.2.44")).hasMessage("RATE_LIMITED");
    }
    @Test void httpSecurityDenialsAreAuditedWithoutRawCredentialsOrIp() throws Exception {
        String rawToken="opaque-credential-never-log-this";
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+rawToken)).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/auth/login").contentType("application/json").content(json.writeValueAsString(Map.of("username","admin.one","password",NEXT))))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/users").header("X-LexO-Service-Key",rawToken)).andExpect(status().isForbidden());
        assertThat(db.queryForList("SELECT type FROM security_events WHERE type IN ('TOKEN_REJECTED','CSRF_REJECTED','ACCESS_DENIED')",String.class))
                .contains("TOKEN_REJECTED","CSRF_REJECTED","ACCESS_DENIED");
        String stored=json.writeValueAsString(db.queryForList("SELECT * FROM security_events"));
        assertThat(stored).doesNotContain(rawToken,NEXT,"127.0.0.1");
    }
    @Test void userProfileAuditPreservesBeforeAfterNullsAndRedactsSecrets() {
        var user=create("profile.audit",Role.VIEWER,List.of());
        users.patch(admin,user.id(),user.version(),Map.of("displayName","Visible name","email","valid@example.org"),"profile-patch");
        var node=json.readTree(db.queryForObject("SELECT changes::text FROM audit_events WHERE event_type='USER_UPDATED' AND request_id='profile-patch'",String.class));
        assertThat(node.get("before").get("displayName").isNull()).isTrue();assertThat(node.get("after").get("email").asText()).isEqualTo("valid@example.org");
        var clearing=new HashMap<String,Object>();clearing.put("email",null);
        users.patch(admin,user.id(),users.view(user.id()).version(),clearing,"clear-profile");
        var cleared=json.readTree(db.queryForObject("SELECT changes::text FROM audit_events WHERE event_type='USER_UPDATED' AND request_id='clear-profile'",String.class));
        assertThat(cleared.get("before").get("email").asText()).isEqualTo("valid@example.org");assertThat(cleared.get("after").get("email").isNull()).isTrue();
    }
    @Test void identityMetricsTrackCommittedChangesAndLiveGauges() throws Exception {
        double successes=metrics.counter("auth_login_success").count(),failures=metrics.counter("auth_login_failure").count(),revocations=metrics.counter("auth_revocation").count();
        var login=auth.login("admin.one",NEXT,"192.0.2.70","metrics-login");
        assertThat(metrics.counter("auth_login_success").count()).isEqualTo(successes+1);
        assertThatThrownBy(()->auth.login("admin.one","incorrect passphrase","192.0.2.71","metrics-fail")).hasMessage("INVALID_CREDENTIALS");
        assertThat(metrics.counter("auth_login_failure").count()).isEqualTo(failures+1);
        assertThat(metrics.find("auth_active_sessions").gauge().value()).isEqualTo(2);
        assertThat(metrics.find("auth_online_users").gauge().value()).isEqualTo(1);
        auth.logout(login.sessionId(),"metrics-logout");auth.logout(login.sessionId(),"metrics-logout-repeat");
        assertThat(metrics.counter("auth_revocation").count()).isEqualTo(revocations+1);
        assertThat(metrics.find("auth_active_sessions").gauge().value()).isEqualTo(1);
        double introspections=metrics.counter("auth_introspection").count();
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("X-LexO-Service-Key",Files.readString(TestKeys.SERVICE)).header("Authorization","Bearer "+adminToken())).andExpect(status().isOk());
        mvc.perform(post("/api/v1/internal/tokens/introspect")).andExpect(status().isUnauthorized());
        assertThat(metrics.counter("auth_introspection").count()).isEqualTo(introspections+2);
        double denied=metrics.counter("auth_authorization_denied").count();
        var viewer=create("metric.viewer",Role.VIEWER,List.of());var p=identity.authenticate(ordinary(viewer.username()).accessToken(),false);
        authorization.check(p,new AuthorizationService.Check(AuthorizationService.Operation.WRITE,List.of(ROOT)),"metric-deny");
        assertThat(metrics.counter("auth_authorization_denied").count()).isEqualTo(denied+1);
        assertThat(metrics.getMeters().stream().filter(m->m.getId().getName().startsWith("auth_")).flatMap(m->m.getId().getTags().stream())).isEmpty();
    }
    private long rows(String table) {
        return db.queryForObject("SELECT count(*) FROM "+table,Long.class);
    }
    private UUID retentionEvent(String occurred,String received) {
        UUID id=UUID.randomUUID();
        db.update("INSERT INTO audit_events(event_id,payload_hash,occurred_at,received_at,event_type,result,source,request_id) "
                +"VALUES(?,repeat('a',64),now()-?::interval,now()-?::interval,'UPDATE','COMMITTED','LEXO_SERVER','retention-test')",id,occurred,received);
        return id;
    }
    private UUID expiredSession(String age) {
        UUID id=UUID.randomUUID();
        db.update("INSERT INTO sessions(id,user_id,absolute_expires_at) VALUES(?,?,now()-?::interval)",id,admin.user().id(),age);
        return id;
    }
    private UUID retainedRefresh(UUID session,String age) {
        UUID id=UUID.randomUUID();
        db.update("INSERT INTO refresh_tokens(id,family_id,session_id,token_hash,expires_at) VALUES(?,?,?,?,now()-?::interval)",
                id,session,session,it.cnr.ilc.lexoauth.security.Secrets.hash(id.toString()),age);
        return id;
    }
    private it.cnr.ilc.lexoauth.config.RetentionProperties retentionSettings(boolean enabled,int batch) {
        return new it.cnr.ilc.lexoauth.config.RetentionProperties(enabled,24,90,24,30,24,batch,60000);
    }
    private Map<String,Integer> customRetention(it.cnr.ilc.lexoauth.config.RetentionProperties settings) {
        return new org.springframework.transaction.support.TransactionTemplate(transactions).execute(status->
                new it.cnr.ilc.lexoauth.operations.RetentionService(db,settings,securitySettings,installationSettings).clean());
    }
    @Test void retentionDeletesOnlyExpiredAuditAndPreservesLateDelivery() {
        UUID old=retentionEvent("25 months","25 months");
        UUID late=retentionEvent("25 months","1 minute");
        UUID fresh=retentionEvent("23 months","25 months");
        db.update("INSERT INTO security_events(id,occurred_at,type,request_id,result) VALUES(?,now()-interval '91 days','LOGIN_FAILURE','retention-test','DENIED')",UUID.randomUUID());
        var removed=retention.clean();
        assertThat(removed.get("audit_events")).isEqualTo(1);
        assertThat(removed.get("security_events")).isEqualTo(1);
        assertThat(db.queryForList("SELECT event_id FROM audit_events WHERE event_id IN (?,?,?)",UUID.class,old,late,fresh)).containsExactlyInAnyOrder(late,fresh);
        assertThat(retention.clean().values()).allMatch(count->count==0);
        assertThat(identity.authenticate(adminToken(),false).user().id()).isEqualTo(admin.user().id());
    }
    @Test void retentionPreservesExpiredRefreshAncestorForReplayOnLiveSession() {
        var login=auth.login("admin.one",NEXT,"192.0.2.82","retention-test");
        var rotated=auth.refresh(login.refresh(),"retention-test");
        db.update("UPDATE refresh_tokens SET expires_at=now()-interval '31 days' WHERE token_hash=?",it.cnr.ilc.lexoauth.security.Secrets.hash(login.refresh()));
        assertThat(retention.clean().get("refresh_tokens")).isZero();
        assertThatThrownBy(()->auth.refresh(login.refresh(),"retention-replay")).hasMessage("REFRESH_TOKEN_REUSE");
        assertThatThrownBy(()->identity.authenticate(rotated.accessToken(),false)).hasMessage("SESSION_REVOKED");
    }
    @Test void retentionRemovesCompleteRefreshChainAndKeepsIdentityAndHistory() {
        var user=create("retention.deleted",Role.EDITOR,List.of());var login=ordinary(user.username());
        auth.refresh(login.refresh(),"retention-test");users.delete(admin,user.id(),"retention-test");
        db.update("UPDATE sessions SET absolute_expires_at=now()-interval '31 days' WHERE id=?",login.sessionId());
        db.update("UPDATE refresh_tokens SET expires_at=now()-interval '31 days' WHERE session_id=?",login.sessionId());
        db.update("UPDATE access_tokens SET expires_at=now()-interval '31 days' WHERE session_id=?",login.sessionId());
        long audit=rows("audit_events");
        var removed=retention.clean();
        assertThat(removed.get("sessions")).isEqualTo(1);
        assertThat(removed.get("refresh_tokens")).isEqualTo(2);
        assertThat(db.queryForObject("SELECT count(*) FROM refresh_tokens WHERE session_id=?",Long.class,login.sessionId())).isZero();
        assertThat(users.view(user.id()).state()).isEqualTo("DELETED");
        assertThat(rows("audit_events")).isEqualTo(audit);
        assertThatThrownBy(()->auth.refresh(login.refresh(),"retention-test")).hasMessage("INVALID_TOKEN");
        auth.logout(login.sessionId(),"retention-test"); // Gone sessions remain an idempotent logout.
    }
    @Test void retentionKeepsRecentRevocationsAndTokensWithinDiagnosticWindow() {
        UUID recent=expiredSession("29 days"),oldWithRecentRefresh=expiredSession("31 days"),oldWithAccess=expiredSession("31 days");
        retainedRefresh(recent,"31 days");retainedRefresh(oldWithRecentRefresh,"29 days");
        db.update("UPDATE sessions SET revoked_at=now() WHERE id=?",recent);
        db.update("INSERT INTO access_tokens(jti,session_id,issued_at,expires_at) VALUES(?,?,now(),now()-interval '23 hours')",UUID.randomUUID(),oldWithAccess);
        assertThat(retention.clean().get("sessions")).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM sessions WHERE id IN (?,?,?)",Long.class,recent,oldWithRecentRefresh,oldWithAccess)).isEqualTo(3);
    }
    @Test void retentionKeepsSessionAdministrationConsistentAfterRemoval() {
        UUID expired=expiredSession("31 days");retainedRefresh(expired,"31 days");
        assertThat(retention.clean().get("sessions")).isEqualTo(1);
        assertThatThrownBy(()->sessionAdmin.revoke(admin,admin.user().id(),
                new SessionAdministration.Revoke(expired,null,"retention-test"),"test")).hasMessage("SESSION_NOT_FOUND");
        sessionAdmin.revoke(admin,admin.user().id(),new SessionAdministration.Revoke(null,true,"retention-test"),"test");
        assertThatThrownBy(()->identity.authenticate(adminToken(),false)).hasMessage("SESSION_REVOKED");
    }
    @Test void retentionAccessAndSetupLedgerKeepAtLeast24HoursAfterExpiry() {
        for(String age:List.of("25 hours","23 hours","-1 hour")) {
            db.update("INSERT INTO access_tokens(jti,session_id,issued_at,expires_at) VALUES(?,?,now()-interval '2 days',now()-?::interval)",UUID.randomUUID(),admin.claims().sid(),age);
            db.update("INSERT INTO password_change_challenges(jti,user_id,session_id,issued_at,expires_at,used_at) VALUES(?,?,?,now()-interval '2 days',now()-?::interval,now())",UUID.randomUUID(),admin.user().id(),UUID.randomUUID(),age);
        }
        long access=rows("access_tokens"),challenges=rows("password_change_challenges");
        var removed=retention.clean();
        assertThat(removed.get("access_tokens")).isEqualTo(1);
        assertThat(removed.get("password_change_challenges")).isEqualTo(1);
        assertThat(rows("access_tokens")).isEqualTo(access-1);
        assertThat(rows("password_change_challenges")).isEqualTo(challenges-1);
    }
    @Test void retentionPreservesActiveLimitsAndBlocks() {
        assertThatThrownBy(()->auth.login("unknown.retention",NEXT,"192.0.2.83","test")).hasMessage("INVALID_CREDENTIALS");
        db.update("UPDATE login_attempts SET window_started_at=now()-interval '2 days',blocked_until=now()+interval '1 hour'");
        db.update("INSERT INTO login_attempts(principal_key,ip_key,window_started_at,failed_count) VALUES(repeat('a',64),repeat('b',64),now()-interval '2 days',5)");
        limits.consume("password","retention-subject","192.0.2.84",null,"test");
        db.update("INSERT INTO request_limits(scope,subject_key,window_started_at,request_count) VALUES('password',repeat('c',64),now()-interval '2 days',5),('unknown',repeat('d',64),now()-interval '2 days',100)");
        var removed=retention.clean();
        assertThat(removed.get("login_attempts")).isEqualTo(1);
        assertThat(removed.get("request_limits")).isEqualTo(1);
        assertThatThrownBy(()->auth.login("unknown.retention",NEXT,"192.0.2.83","test")).hasMessage("RATE_LIMITED");
        assertThat(db.queryForObject("SELECT count(*) FROM request_limits WHERE scope='password'",Integer.class)).isEqualTo(2);
        assertThat(db.queryForObject("SELECT count(*) FROM request_limits WHERE scope='unknown'",Integer.class)).isEqualTo(1);
    }
    @Test void retentionCanBeDisabledAndDrainsBoundedBatches() {
        for(int i=0;i<3;i++) retentionEvent("25 months","25 months");
        long initial=rows("audit_events");
        assertThat(customRetention(retentionSettings(false,2))).isEmpty();
        assertThat(rows("audit_events")).isEqualTo(initial);
        assertThat(customRetention(retentionSettings(true,2)).get("audit_events")).isEqualTo(2);
        assertThat(customRetention(retentionSettings(true,2)).get("audit_events")).isEqualTo(1);
        assertThat(customRetention(retentionSettings(true,2)).get("audit_events")).isZero();
    }
    @Test void retentionSupportsInstallationSpecificDurations() {
        retentionEvent("2 months","2 months");
        var shortPolicy=new it.cnr.ilc.lexoauth.config.RetentionProperties(true,1,2,48,60,48,1000,60000);
        UUID session=expiredSession("31 days");retainedRefresh(session,"31 days");
        db.update("INSERT INTO security_events(id,occurred_at,type,request_id,result) VALUES(?,now()-interval '3 days','LOGIN_FAILURE','test','DENIED')",UUID.randomUUID());
        var removed=customRetention(shortPolicy);
        assertThat(removed.get("audit_events")).isEqualTo(1);
        assertThat(removed.get("security_events")).isEqualTo(1);
        assertThat(removed.get("sessions")).isZero();
    }
    @Test void retentionRollbackRestoresEveryStore() {
        retentionEvent("25 months","25 months");UUID session=expiredSession("31 days");retainedRefresh(session,"31 days");
        long audit=rows("audit_events"),sessions=rows("sessions"),refresh=rows("refresh_tokens");
        new org.springframework.transaction.support.TransactionTemplate(transactions).executeWithoutResult(status->{
            assertThat(retention.clean().get("sessions")).isEqualTo(1);status.setRollbackOnly();
        });
        assertThat(rows("audit_events")).isEqualTo(audit);
        assertThat(rows("sessions")).isEqualTo(sessions);
        assertThat(rows("refresh_tokens")).isEqualTo(refresh);
    }
    @Test void retentionSkipsRowsLockedByAnActiveTransaction() throws Exception {
        UUID session=expiredSession("31 days");retainedRefresh(session,"31 days");
        var locked=new CountDownLatch(1);var release=new CountDownLatch(1);
        try(var executor=Executors.newSingleThreadExecutor()) {
            var holder=executor.submit(()->new org.springframework.transaction.support.TransactionTemplate(transactions).executeWithoutResult(status->{
                db.queryForMap("SELECT id FROM sessions WHERE id=? FOR UPDATE",session);locked.countDown();
                try { assertThat(release.await(15,TimeUnit.SECONDS)).isTrue(); } catch(InterruptedException e) { throw new RuntimeException(e); }
            }));
            try {
                assertThat(locked.await(5,TimeUnit.SECONDS)).isTrue();
                assertThat(retention.clean().get("sessions")).isZero();
            } finally { release.countDown(); }
            holder.get(15,TimeUnit.SECONDS);
        }
        assertThat(retention.clean().get("sessions")).isEqualTo(1);
    }
    @Test void retentionConcurrentWorkersUseOneDatabaseLock() throws Exception {
        UUID event=retentionEvent("25 months","25 months");
        var locked=new CountDownLatch(1);var release=new CountDownLatch(1);
        try(var executor=Executors.newSingleThreadExecutor()) {
            var holder=executor.submit(()->new org.springframework.transaction.support.TransactionTemplate(transactions).executeWithoutResult(status->{
                db.execute("SELECT pg_advisory_xact_lock(704198260104::bigint)");locked.countDown();
                try { assertThat(release.await(15,TimeUnit.SECONDS)).isTrue(); } catch(InterruptedException e) { throw new RuntimeException(e); }
            }));
            try {
                assertThat(locked.await(5,TimeUnit.SECONDS)).isTrue();assertThat(retention.clean()).isEmpty();
                assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_id=?",Integer.class,event)).isEqualTo(1);
            } finally { release.countDown(); }
            holder.get(15,TimeUnit.SECONDS);
        }
        assertThat(retention.clean().get("audit_events")).isEqualTo(1);
    }
    @Test void requestQuotaSurvivesBusinessRollbackButRevocationMetricDoesNot() {
        double before=metrics.counter("auth_revocation").count();
        var tx=new org.springframework.transaction.support.TransactionTemplate(transactions);
        tx.executeWithoutResult(status->{
            limits.consume("password",admin.user().id().toString(),"192.0.2.22",admin.user().id(),"rollback-limit");
            auth.logout(admin.claims().sid(),"rollback-logout");status.setRollbackOnly();
        });
        assertThat(db.queryForObject("SELECT max(request_count) FROM request_limits WHERE scope='password'",Integer.class)).isEqualTo(1);
        assertThat(db.queryForObject("SELECT revoked_at IS NULL FROM sessions WHERE id=?",Boolean.class,admin.claims().sid())).isTrue();
        assertThat(metrics.counter("auth_revocation").count()).isEqualTo(before);
    }

}
