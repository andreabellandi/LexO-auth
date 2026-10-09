package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthService;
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
@AutoConfigureMockMvc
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
}
