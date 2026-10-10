package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthService;
import it.cnr.ilc.lexoauth.common.ApiException;
import it.cnr.ilc.lexoauth.installation.InstallationService;
import it.cnr.ilc.lexoauth.security.Secrets;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import it.cnr.ilc.lexoauth.user.*;
import jakarta.servlet.http.Cookie;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.*;
import org.springframework.test.web.servlet.*;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc(print=org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint.NONE)
@ActiveProfiles("test")
class InstallationIT {
    static final String PATH="/api/v1/auth/installation",TEMP="Temporary installer password 🔒",NEXT="Changed installer password 🔐";
    static final Path CODE=privateFile();
    private static Path privateFile() {try{return Files.createTempDirectory("lexo-installation-").resolve("code");}catch(Exception ex){throw new IllegalStateException();}}
    @DynamicPropertySource static void configuration(DynamicPropertyRegistry r) {
        AuthTestEnvironment.configure(r);r.add("lexo.installation.enabled",()->true);r.add("lexo.installation.token-file",CODE::toString);
    }
    @Autowired InstallationService installation;
    @Autowired BootstrapAdmin bootstrap;
    @Autowired AuthService auth;
    @Autowired LiveIdentity identity;
    @Autowired JdbcTemplate db;
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    String code,csrf;
    @BeforeEach void reset() throws Exception {
        db.execute("TRUNCATE request_limits,users,audit_events,security_events,login_attempts CASCADE");
        db.update("INSERT INTO installation_state(id) VALUES(true)");
        Files.deleteIfExists(CODE);assertThat(installation.initialize(false)).isTrue();code=Files.readString(CODE).strip();
        var response=mvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn().getResponse();
        csrf=json.readTree(response.getContentAsString()).get("csrfToken").asText();
    }
    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder request(String token,String body) {
        var request=post(PATH+"/administrator").header("Origin","http://localhost:3000")
                .header("X-CSRF-Token",csrf).cookie(new Cookie("XSRF-TOKEN",csrf)).contentType("application/json").content(body);
        if(token!=null) request.header("X-LexO-Installation-Token",token);return request;
    }
    private String body(String username) throws Exception {return json.writeValueAsString(Map.of("username",username,"password",TEMP));}
    private ResultActions create(String token,String username) throws Exception {return mvc.perform(request(token,body(username)));}
    private void empty() {
        assertThat(db.queryForObject("SELECT count(*) FROM users",Integer.class)).isZero();
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events",Integer.class)).isZero();assertThat(installation.required()).isTrue();
    }
    @Test void startupCreatesPrivateExpiringCodeAndOnlyPublishesAvailability() throws Exception {
        assertThat(Files.getPosixFilePermissions(CODE)).isEqualTo(PosixFilePermissions.fromString("rw-------"));
        assertThat(code.matches("[A-Za-z0-9_-]{43}")).isTrue();
        assertThat(java.security.MessageDigest.isEqual(Secrets.hash(code),db.queryForObject("SELECT token_hash FROM installation_state",byte[].class))).isTrue();
        assertThat(db.queryForObject("SELECT token_expires_at BETWEEN now()+interval '29 minutes' AND now()+interval '31 minutes' FROM installation_state",Boolean.class)).isTrue();
        mvc.perform(get(PATH+"/status")).andExpect(status().isOk()).andExpect(header().string("Cache-Control","no-store"))
                .andExpect(content().json("{\"installationRequired\":true}"));empty();
    }
    @Test void frontendCreatesFirstAdministratorThenUsesExistingPasswordChangeAndLogin() throws Exception {
        var response=create(code,"First.Admin").andExpect(status().isCreated()).andExpect(jsonPath("$.role").value("ADMINISTRATOR"))
                .andExpect(jsonPath("$.mustChangePassword").value(true)).andExpect(jsonPath("$.resourceUris").isEmpty())
                .andExpect(jsonPath("$.globalAccess").value(true)).andExpect(header().exists("Location")).andExpect(header().exists("ETag"))
                .andReturn().getResponse();
        var node=json.readTree(response.getContentAsString());assertThat(node.has("password_hash") || node.has("accessToken")).isFalse();
        assertThat(response.getContentAsString().contains(code) || response.getContentAsString().contains(TEMP)).isFalse();
        assertThat(Files.exists(CODE)).isFalse();assertThat(installation.required()).isFalse();
        assertThat(db.queryForObject("SELECT completed_at IS NOT NULL AND token_hash IS NULL AND token_expires_at IS NULL FROM installation_state",Boolean.class)).isTrue();
        assertThat(db.queryForObject("SELECT count(*) FROM sessions",Integer.class)).isZero();
        var challenge=auth.login("first.admin",TEMP,"127.0.0.1","installation-test");
        assertThat(challenge.accessToken()).isNull();
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+challenge.passwordChangeToken())).andExpect(status().isUnauthorized());
        auth.changePassword(identity.authenticate(challenge.passwordChangeToken(),true),null,NEXT,"installation-test");
        var login=auth.login("first.admin",NEXT,"127.0.0.1","installation-test");
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isOk());
        create(code,"second.admin").andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("INSTALLATION_COMPLETED"));
        assertThat(installation.initialize(true)).isFalse();assertThat(Files.exists(CODE)).isFalse();
        mvc.perform(get(PATH+"/status")).andExpect(content().json("{\"installationRequired\":false}"));
    }
    @ParameterizedTest @NullSource @ValueSource(strings={"", "installer", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "malformed.code"})
    void missingWrongOrMalformedCodeCannotCreateAnyUser(String bad) throws Exception {
        create(bad,"blocked.admin").andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INSTALLATION_TOKEN_INVALID"));empty();
    }
    @Test void expiredCodeIsRejectedAndLocalRenewalInvalidatesOldCode() throws Exception {
        db.update("UPDATE installation_state SET token_expires_at=now()-interval '1 second'");
        create(code,"expired.admin").andExpect(status().isUnauthorized());empty();
        assertThat(installation.initialize(true)).isTrue();String renewed=Files.readString(CODE).strip();assertThat(renewed.equals(code)).isFalse();
        create(code,"old.admin").andExpect(status().isUnauthorized());create(renewed,"new.admin").andExpect(status().isCreated());
    }
    @Test void codeExpiringWhileWaitingForAdminLockCannotCreateAdministrator() throws Exception {
        db.update("UPDATE installation_state SET token_expires_at=clock_timestamp()+interval '2 seconds'");
        try(var executor=Executors.newSingleThreadExecutor();var connection=db.getDataSource().getConnection()) {
            connection.setAutoCommit(false);
            try(var lock=connection.createStatement()) {lock.execute("SELECT pg_advisory_xact_lock(76001001)");}
            var pending=executor.submit(()->create(code,"late.admin").andReturn().getResponse().getStatus());
            try {
                long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
                boolean waiting=false;
                do {
                    waiting=db.queryForObject("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%76001001%')",Boolean.class);
                    if(!waiting) Thread.sleep(25);
                } while(!waiting && System.nanoTime()<deadline);
                assertThat(waiting).isTrue();
                while(!db.queryForObject("SELECT token_expires_at<=clock_timestamp() FROM installation_state",Boolean.class)
                        && System.nanoTime()<deadline) Thread.sleep(25);
            } finally {connection.commit();}
            assertThat(pending.get(10,TimeUnit.SECONDS)).isEqualTo(401);empty();
        }
    }
    @Test void restartPreservesLiveCodeAndOriginalExpiryAndRefreshesExpiredCode() throws Exception {
        var expiry=db.queryForObject("SELECT token_expires_at FROM installation_state",java.sql.Timestamp.class);
        assertThat(installation.initialize(false)).isFalse();assertThat(Files.readString(CODE).strip().equals(code)).isTrue();
        assertThat(db.queryForObject("SELECT token_expires_at FROM installation_state",java.sql.Timestamp.class)).isEqualTo(expiry);
        db.update("UPDATE installation_state SET token_expires_at=now()-interval '1 second'");
        assertThat(installation.initialize(false)).isTrue();assertThat(Files.readString(CODE).strip().equals(code)).isFalse();
    }
    @Test void csrfCodeAndOriginAreAllRequired() throws Exception {
        mvc.perform(post(PATH+"/administrator").header("X-LexO-Installation-Token",code).contentType("application/json").content(body("bad.csrf")))
                .andExpect(status().isForbidden());
        mvc.perform(request(code,body("bad.origin")).header("Sec-Fetch-Site","cross-site")).andExpect(status().isForbidden());
        mvc.perform(request(code,body("no.cookie")).with(r->{r.setCookies(new Cookie("XSRF-TOKEN","wrong"));return r;})).andExpect(status().isForbidden());empty();
    }
    @Test void corsAllowsInstallationHeaderOnlyForInstallationAndTrustedOrigin() throws Exception {
        mvc.perform(options(PATH+"/administrator").header("Origin","http://localhost:3000").header("Access-Control-Request-Method","POST")
                .header("Access-Control-Request-Headers","content-type,x-csrf-token,x-lexo-installation-token")).andExpect(status().isOk());
        mvc.perform(options("/api/v1/users").header("Origin","http://localhost:3000").header("Access-Control-Request-Method","POST")
                .header("Access-Control-Request-Headers","x-lexo-installation-token")).andExpect(status().isForbidden());
        mvc.perform(request(code,body("bad.origin")).with(r->{r.removeHeader("Origin");r.addHeader("Origin","https://untrusted.invalid");return r;})).andExpect(status().isForbidden());empty();
    }
    @ParameterizedTest @ValueSource(strings={
        "{\"username\":\"admin.one\",\"password\":\"short\"}",
        "{\"username\":\"_invalid\",\"password\":\"Long enough password\"}",
        "{\"username\":\"admin.one\",\"password\":\"Long enough password\",\"role\":\"VIEWER\"}",
        "{\"username\":\"admin.one\",\"password\":\"Long enough password\",\"resourceUris\":[]}",
        "{\"username\":123,\"password\":\"Long enough password\"}"})
    void invalidDataCannotConsumeCodeOrPartiallyCreateAdmin(String body) throws Exception {
        int result=mvc.perform(request(code,body)).andReturn().getResponse().getStatus();assertThat(result).isIn(400,422);empty();
        assertThat(Files.readString(CODE).strip().equals(code)).isTrue();create(code,"valid.admin").andExpect(status().isCreated());
    }
    @Test void usernameConflictRollsBackAndLeavesCodeUsable() throws Exception {
        db.update("INSERT INTO users(id,username,password_hash,role,state) VALUES(?,?,'unused-fixture','VIEWER','ACTIVE')",UUID.randomUUID(),"existing.user");
        create(code,"existing.user").andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("USERNAME_ALREADY_EXISTS"));
        assertThat(installation.required()).isTrue();assertThat(Files.exists(CODE)).isTrue();
        create(code,"first.admin").andExpect(status().isCreated());assertThat(db.queryForObject("SELECT count(*) FROM users",Integer.class)).isEqualTo(2);
    }
    @Test void parallelFrontendRequestsCreateExactlyOneAdminAndOneAuditEvent() throws Exception {
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);
            Callable<Integer> first=()->{barrier.await();return create(code,"first.admin").andReturn().getResponse().getStatus();};
            Callable<Integer> second=()->{barrier.await();return create(code,"second.admin").andReturn().getResponse().getStatus();};
            var a=executor.submit(first);var b=executor.submit(second);
            assertThat(List.of(a.get(20,TimeUnit.SECONDS),b.get(20,TimeUnit.SECONDS))).containsExactlyInAnyOrder(201,409);
        }
        assertThat(db.queryForObject("SELECT count(*) FROM users",Integer.class)).isEqualTo(1);
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events",Integer.class)).isEqualTo(1);
    }
    @Test void localCliAndFrontendSerializeTheSameFirstAdminTransaction() throws Exception {
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);
            var cli=executor.submit(()->{barrier.await();return bootstrap.create("cli.admin",TEMP);});
            var web=executor.submit(()->{barrier.await();return create(code,"web.admin").andReturn().getResponse().getStatus();});
            boolean cliCreated=cli.get(20,TimeUnit.SECONDS);int webStatus=web.get(20,TimeUnit.SECONDS);
            assertThat(webStatus).isEqualTo(cliCreated?409:201);
        }
        assertThat(db.queryForObject("SELECT count(*) FROM users",Integer.class)).isEqualTo(1);assertThat(installation.required()).isFalse();
    }
    @Test void completedMarkerSurvivesDisabledAndDeletedAdministratorAndCodeFileAbsence() throws Exception {
        create(code,"first.admin").andExpect(status().isCreated());
        for(String state:List.of("DISABLED","DELETED")) {
            db.update("UPDATE users SET state=?",state);
            assertThat(installation.initialize(true)).isFalse();assertThat(installation.required()).isFalse();
            create(code,"other.admin").andExpect(status().isConflict());
        }
        assertThat(Files.exists(CODE)).isFalse();
    }
    @Test void installationTokenIsNotAUserOrServiceCredential() throws Exception {
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+code)).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/internal/resources/upsert").header("X-LexO-Service-Key",code)
                .contentType("application/json").content("{\"resources\":[]}")).andExpect(status().isUnauthorized());empty();
    }
    @Test void persistentIpLimitSurvivesRestartsAndDoesNotBlockAnotherInstallerIp() throws Exception {
        for(int i=0;i<5;i++) create("wrong","blocked.admin").andExpect(status().isUnauthorized());
        assertThat(installation.initialize(false)).isFalse();
        create(code,"first.admin").andExpect(status().isTooManyRequests()).andExpect(header().exists("Retry-After"));empty();
        mvc.perform(request(code,body("first.admin")).with(r->{r.setRemoteAddr("192.0.2.20");return r;})).andExpect(status().isCreated());
        String events=json.writeValueAsString(db.queryForList("SELECT * FROM security_events"));
        assertThat(events.contains(code) || events.contains(TEMP) || events.contains(csrf)).isFalse();
    }
    @Test void unsafeCodeFileFailsClosedWithoutRewritingIt() throws Exception {
        Files.setPosixFilePermissions(CODE,PosixFilePermissions.fromString("rw-r--r--"));
        assertThatThrownBy(()->installation.initialize(false)).hasMessageContaining("private regular file");empty();
        Files.setPosixFilePermissions(CODE,PosixFilePermissions.fromString("rw-------"));
        var other=Files.createTempFile(CODE.getParent(),"unrelated-",".txt");Files.writeString(other,"unchanged");Files.delete(CODE);Files.createSymbolicLink(CODE,other);
        try {assertThatThrownBy(()->installation.initialize(true)).hasMessageContaining("private regular file");assertThat(Files.readString(other)).isEqualTo("unchanged");}
        finally {Files.delete(CODE);Files.delete(other);}
    }
    @Test void completedInstallationCannotBeReopenedByCliEvenWhenNoAdministratorRoleRemains() throws Exception {
        create(code,"first.admin").andExpect(status().isCreated());
        db.update("UPDATE users SET role='VIEWER'"); // Simulates an externally altered/imported database.
        assertThat(installation.required()).isFalse();assertThat(installation.initialize(true)).isFalse();
        assertThat(bootstrap.create("other.admin",TEMP)).isFalse();
        create(code,"web.admin").andExpect(status().isConflict());
        assertThat(db.queryForObject("SELECT count(*) FROM users",Integer.class)).isEqualTo(1);
    }
    @Test void missingCodeFileCanBeRecoveredWithoutCreatingUsersOrReopeningCompletedSetup() throws Exception {
        Files.delete(CODE);assertThat(installation.initialize(false)).isTrue();
        String recovered=Files.readString(CODE).strip();assertThat(recovered.equals(code)).isFalse();
        create(code,"old.admin").andExpect(status().isUnauthorized());empty();
        create(recovered,"recovered.admin").andExpect(status().isCreated());
        assertThat(installation.initialize(true)).isFalse();assertThat(Files.exists(CODE)).isFalse();
    }
    @Test void setupPageAndAssetsArePublicButOtherStaticPathsRemainClosed() throws Exception {
        mvc.perform(get("/install.html")).andExpect(status().isOk()).andExpect(content().string(org.hamcrest.Matchers.containsString("Prima installazione")));
        mvc.perform(get("/installation.js")).andExpect(status().isOk());mvc.perform(get("/installation.css")).andExpect(status().isOk());
        mvc.perform(get("/other.html")).andExpect(status().isUnauthorized());
    }
    @Test void upgradingDatabaseWithAnExistingAdminClosesInstallationAutomatically() {
        String schema="install_upgrade_"+UUID.randomUUID().toString().replace("-","");
        var config=org.flywaydb.core.Flyway.configure().dataSource(db.getDataSource()).schemas(schema).defaultSchema(schema).cleanDisabled(false);
        try {
            config.target(org.flywaydb.core.api.MigrationVersion.fromVersion("5")).load().migrate();
            UUID id=UUID.randomUUID();db.update("INSERT INTO "+schema+".users(id,username,password_hash,role,state) VALUES(?,?,'unused-fixture','ADMINISTRATOR','DELETED')",id,"old.admin");
            config.target(org.flywaydb.core.api.MigrationVersion.LATEST).load().migrate();
            assertThat(db.queryForObject("SELECT completed_at IS NOT NULL AND token_hash IS NULL AND administrator_id=? FROM "+schema+".installation_state",Boolean.class,id)).isTrue();
            assertThat(config.load().migrate().migrationsExecuted).isZero();
        } finally {config.load().clean();}
    }
}
