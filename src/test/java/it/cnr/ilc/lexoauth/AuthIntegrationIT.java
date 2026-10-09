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
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Real PostgreSQL: isolated Testcontainers 17 by default; TEST_DB_URL only for a disposable test database. */
@SpringBootTest
@AutoConfigureMockMvc(print=org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint.NONE)
@org.springframework.test.context.ActiveProfiles("test")
class AuthIntegrationIT {
    private static PostgreSQLContainer container;
    private static final String TEMP="Temporary passphrase for tests 🔒";
    private static final String NEXT="Changed passphrase for tests 🔐";
    private static final String ROOT="https://example.org/lexicon/a";
    @DynamicPropertySource static void config(DynamicPropertyRegistry r) throws Exception {
        String external=System.getenv("TEST_DB_URL");
        if(external==null) {
            container=new PostgreSQLContainer("postgres:17"); container.start();
            r.add("spring.datasource.url",container::getJdbcUrl); r.add("spring.datasource.username",container::getUsername); r.add("spring.datasource.password",container::getPassword);
        } else {
            r.add("spring.datasource.url",()->external); r.add("spring.datasource.username",()->System.getenv("TEST_DB_USERNAME"));
            r.add("spring.datasource.password",()->System.getenv().getOrDefault("TEST_DB_PASSWORD",""));
        }
        r.add("lexo.issuer",()->"http://localhost:8081"); r.add("lexo.audience",()->"lexo-server");
        r.add("lexo.private-key-file",()->TestKeys.PRIVATE.toString()); r.add("lexo.active-kid",()->"test-key");
        r.add("lexo.service-key-file",()->TestKeys.SERVICE.toString()); r.add("lexo.allowed-origins",()->"http://localhost:3000");
        r.add("lexo.cookie-secure",()->false);
    }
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
    LiveIdentity.Principal admin;
    @BeforeEach void reset() {
        db.execute("TRUNCATE users,resource_catalog,user_resources,sessions,refresh_tokens,access_tokens,password_change_challenges,login_attempts,resource_sync_runs,resource_sync_items,audit_events,security_events CASCADE");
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
    @Test void A01_A02_migrationAndIdempotentBootstrap() {
        assertThat(bootstrap.create("other.admin",TEMP)).isFalse();
        assertThat(db.queryForObject("SELECT count(*) FROM users WHERE role='ADMINISTRATOR'",Integer.class)).isEqualTo(1);
        assertThat(db.queryForObject("SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('users','resource_catalog','user_resources','sessions','refresh_tokens','access_tokens','password_change_challenges','login_attempts','resource_sync_runs','resource_sync_items','audit_events','security_events')",Integer.class)).isEqualTo(12);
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
        for(int i=0;i<5;i++) assertThatThrownBy(()->auth.login("unknown.user",TEMP,"192.0.2.1","test")).hasMessage("INVALID_CREDENTIALS");
        assertThatThrownBy(()->auth.login("unknown.user",TEMP,"192.0.2.1","test")).hasMessage("RATE_LIMITED");
        assertThatThrownBy(()->auth.login("admin.one","incorrect password","192.0.2.2","test")).hasMessage("INVALID_CREDENTIALS");
        assertThat(db.queryForObject("SELECT failed_count FROM login_attempts WHERE failed_count=5",Integer.class)).isEqualTo(5);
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
    @Test void bootstrapCanStartWithoutHttpServer() {
        var values=new HashMap<String,Object>();
        values.put("spring.profiles.active","test");
        values.put("spring.datasource.url",db.getDataSource() instanceof com.zaxxer.hikari.HikariDataSource source?source.getJdbcUrl():System.getenv("TEST_DB_URL"));
        values.put("spring.datasource.username",db.getDataSource() instanceof com.zaxxer.hikari.HikariDataSource source?source.getUsername():System.getenv("TEST_DB_USERNAME"));
        values.put("spring.datasource.password",db.getDataSource() instanceof com.zaxxer.hikari.HikariDataSource source?source.getPassword():"");
        values.put("lexo.issuer","http://localhost:8081");values.put("lexo.audience","lexo-server");values.put("lexo.private-key-file",TestKeys.PRIVATE.toString());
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
            } finally { configuration.target(org.flywaydb.core.api.MigrationVersion.LATEST).load().clean(); }
        }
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
}
