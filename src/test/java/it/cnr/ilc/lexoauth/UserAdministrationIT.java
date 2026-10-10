package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthService;
import it.cnr.ilc.lexoauth.resource.CatalogService;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import it.cnr.ilc.lexoauth.user.*;
import java.sql.Timestamp;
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
import tools.jackson.databind.*;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc(print=org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint.NONE)
@ActiveProfiles("test")
class UserAdministrationIT {
    private static final String TEMP="Temporary administration fixture 🔒",NEXT="Changed administration fixture 🔐";
    private static final String ROOT="urn:lexo:user-administration";
    @DynamicPropertySource static void configuration(DynamicPropertyRegistry r) { AuthTestEnvironment.configure(r); }
    @Autowired BootstrapAdmin bootstrap;
    @Autowired AuthService auth;
    @Autowired LiveIdentity identity;
    @Autowired UserService users;
    @Autowired CatalogService catalog;
    @Autowired JdbcTemplate db;
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    LiveIdentity.Principal admin;
    String bearer;
    @BeforeEach void reset() {
        db.execute("TRUNCATE request_limits,users,resource_catalog,user_resources,sessions,refresh_tokens,access_tokens,password_change_challenges,login_attempts,resource_sync_runs,resource_sync_items,audit_events,security_events CASCADE");
        db.update("INSERT INTO installation_state(id) VALUES(true)");
        assertThat(bootstrap.create("admin.one",TEMP)).isTrue();bearer=ordinary("admin.one").accessToken();
        admin=identity.authenticate(bearer,false);
        catalog.upsert(List.of(new CatalogService.Root(ROOT,CatalogService.Kind.LEXICON,"Administration fixture")),"admin-test");
    }
    private AuthService.LoginResult ordinary(String name) {
        var setup=auth.login(name,TEMP,"127.0.0.1","test");
        auth.changePassword(identity.authenticate(setup.passwordChangeToken(),true),null,NEXT,"test");
        return auth.login(name,NEXT,"127.0.0.1","test");
    }
    private UserView create(String name,Role role,List<String> roots) {
        return users.create(admin,new UserService.Create(name,TEMP,role,null,null,roots),"admin-fixture");
    }
    private Map<String,Object> createBody(String name,Object role) {
        Map<String,Object> body=new LinkedHashMap<>();body.put("username",name);body.put("initialPassword",TEMP);body.put("role",role);return body;
    }
    private Map<String,Object> mutations() {
        // Request/security counters can change on rejection; domain state must remain identical.
        return Map.of("users",db.queryForList("SELECT * FROM users ORDER BY id"),
                "grants",db.queryForList("SELECT * FROM user_resources ORDER BY user_id,resource_uri"),
                "audit",db.queryForList("SELECT * FROM audit_events ORDER BY event_id"),
                "sessions",db.queryForList("SELECT * FROM sessions ORDER BY id"));
    }
    private ResultActions postUser(Map<String,Object> body) throws Exception {
        return mvc.perform(post("/api/v1/users").header("Authorization","Bearer "+bearer)
                .contentType("application/json").content(json.writeValueAsString(body)));
    }
    private ResultActions patchUser(UserView user,String body) throws Exception {
        return mvc.perform(patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+bearer)
                .header("If-Match","\""+users.view(user.id()).version()+"\"").contentType("application/json").content(body));
    }
    private void publicUser(JsonNode node) {
        Set<String> fields=new HashSet<>();node.properties().forEach(e->fields.add(e.getKey()));
        assertThat(fields).containsExactlyInAnyOrder("id","username","displayName","email","role","state","mustChangePassword",
                "globalAccess","resourceUris","version","authzVersion");
    }
    @ParameterizedTest @EnumSource(Role.class)
    void A03_A05_eachRoleCanBeCreatedReadUpdatedAndLogicallyDeletedThroughHttp(Role role) throws Exception {
        var body=createBody("Managed.User",role.name());body.put("displayName","Managed user");body.put("email","managed@example.org");
        List<String> roots=role==Role.ADMINISTRATOR?List.of():List.of(ROOT);body.put("resourceUris",roots);
        var response=postUser(body).andExpect(status().isCreated()).andExpect(header().string("Cache-Control","no-store"))
                .andExpect(jsonPath("$.username").value("managed.user")).andExpect(jsonPath("$.role").value(role.name()))
                .andExpect(jsonPath("$.state").value("ACTIVE")).andExpect(jsonPath("$.mustChangePassword").value(true))
                .andExpect(jsonPath("$.globalAccess").value(role==Role.ADMINISTRATOR)).andReturn().getResponse();
        var node=json.readTree(response.getContentAsString());publicUser(node);UUID id=UUID.fromString(node.get("id").asText());
        long version=node.get("version").asLong(),authz=node.get("authzVersion").asLong();
        assertThat(response.getHeader("Location")).isEqualTo("/api/v1/users/"+id);assertThat(response.getHeader("ETag")).isEqualTo("\""+version+"\"");
        var actual=json.convertValue(node.get("resourceUris"),json.getTypeFactory().constructCollectionType(List.class,String.class));assertThat(actual).isEqualTo(roots);
        String hash=db.queryForObject("SELECT password_hash FROM users WHERE id=?",String.class,id);
        assertThat(hash.startsWith("$argon2id$")).isTrue();assertThat(hash.equals(TEMP)).isFalse();
        mvc.perform(get("/api/v1/users/"+id).header("Authorization","Bearer "+bearer)).andExpect(status().isOk())
                .andExpect(header().string("ETag",response.getHeader("ETag"))).andExpect(jsonPath("$.displayName").value("Managed user"));
        var updated=mvc.perform(patch("/api/v1/users/"+id).header("Authorization","Bearer "+bearer).header("If-Match",response.getHeader("ETag"))
                .contentType("application/json").content("{\"username\":\"Renamed.User\",\"displayName\":null,\"email\":null}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.username").value("renamed.user")).andExpect(jsonPath("$.displayName").isEmpty())
                .andExpect(jsonPath("$.email").isEmpty()).andExpect(jsonPath("$.version").value(version+1)).andExpect(jsonPath("$.authzVersion").value(authz))
                .andReturn().getResponse();publicUser(json.readTree(updated.getContentAsString()));
        var login=ordinary("renamed.user");
        mvc.perform(delete("/api/v1/users/"+id).header("Authorization","Bearer "+bearer)).andExpect(status().isNoContent());
        UserView deleted=users.view(id);assertThat(deleted.state()).isEqualTo("DELETED");
        assertThat(db.queryForObject("SELECT deleted_at FROM users WHERE id=?",Timestamp.class,id)).isNotNull();
        assertThat(db.queryForObject("SELECT count(*) FROM users WHERE id=?",Integer.class,id)).isEqualTo(1);
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/users/"+id).header("Authorization","Bearer "+bearer)).andExpect(status().isOk()).andExpect(jsonPath("$.state").value("DELETED"));
        var before=mutations();mvc.perform(delete("/api/v1/users/"+id).header("Authorization","Bearer "+bearer)).andExpect(status().isNoContent());assertThat(mutations().equals(before)).isTrue();
        patchUser(deleted,"{\"state\":\"ACTIVE\"}").andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("USER_NOT_FOUND"));
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='USER_DELETED' AND details->>'targetUserId'=?",Integer.class,id.toString())).isEqualTo(1);
    }
    @ParameterizedTest @ValueSource(strings={"SUPERUSER","editor","","0","numeric","array","object","null"})
    void A03_nonContractRolesAreRejectedWithoutCreatingUsers(String scenario) throws Exception {
        Object role=switch(scenario) {case "numeric"->0;case "array"->List.of("EDITOR","VIEWER");case "object"->Map.of("name","ADMINISTRATOR");case "null"->null;default->scenario;};
        var before=mutations();postUser(createBody("invalid.role",role)).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        assertThat(mutations().equals(before)).isTrue();
    }
    @ParameterizedTest @ValueSource(strings={"id","state","isAdmin","mustChangePassword","authzVersion","password_hash"})
    void creationRejectsUnknownOrServerOwnedFields(String field) throws Exception {
        var before=mutations();var body=createBody("extra.field","VIEWER");body.put(field,"client-controlled");
        postUser(body).andExpect(status().isBadRequest());assertThat(mutations().equals(before)).isTrue();
    }
    @ParameterizedTest @ValueSource(strings={"{\"displayName\":\" \"}","{\"displayName\":\"\"}","{\"displayName\":false}",
        "{\"email\":\"\"}","{\"email\":\"missing-at\"}","{\"email\":\"a..b@example.org\"}","{\"email\":\"a@example..org\"}","{\"email\":123}","{\"username\":123}"})
    void createAndPatchApplyTheSameProfileValidationWithoutMutations(String fragment) throws Exception {
        var user=create("profile.viewer",Role.VIEWER,List.of(ROOT));var before=mutations();
        Map<String,Object> fields=json.readValue(fragment,json.getTypeFactory().constructMapType(Map.class,String.class,Object.class));
        var body=createBody("invalid.profile","VIEWER");body.putAll(fields);
        postUser(body).andExpect(status().isBadRequest());patchUser(user,fragment).andExpect(status().isBadRequest());assertThat(mutations().equals(before)).isTrue();
    }
    @Test void validOptionalEmailHasTheSameMeaningDuringCreateAndPatch() throws Exception {
        var body=createBody("email.viewer","VIEWER");body.put("email","user@localhost");
        var response=postUser(body).andExpect(status().isCreated()).andReturn().getResponse();UUID id=UUID.fromString(json.readTree(response.getContentAsString()).get("id").asText());
        patchUser(users.view(id),"{\"email\":\"other@localhost\"}").andExpect(status().isOk()).andExpect(jsonPath("$.email").value("other@localhost"));
    }
    @Test void legacyProfileValuesDoNotBlockDisablingOrRepairingTheAccount() throws Exception {
        var user=create("legacy.viewer",Role.VIEWER,List.of());var login=ordinary(user.username());
        // The prior PATCH regex accepted consecutive dots, unlike Bean Validation on create.
        db.update("UPDATE users SET email='a..b@example.org' WHERE id=?",user.id());
        patchUser(users.view(user.id()),"{\"state\":\"DISABLED\"}").andExpect(status().isOk()).andExpect(jsonPath("$.state").value("DISABLED"));
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
        patchUser(users.view(user.id()),"{\"email\":null}").andExpect(status().isOk()).andExpect(jsonPath("$.email").isEmpty());
    }
    @ParameterizedTest @ValueSource(strings={"displayName","email"})
    void oversizedProfileFieldsAreRejectedInCreateAndPatch(String field) throws Exception {
        var user=create("bounded.viewer",Role.VIEWER,List.of());var before=mutations();
        String value=field.equals("displayName")?"n".repeat(121):"a".repeat(64)+"@"+"b".repeat(63)+"."+"c".repeat(63)+"."+"d".repeat(62);
        var body=createBody("oversized.viewer","VIEWER");body.put(field,value);
        postUser(body).andExpect(status().isBadRequest());patchUser(user,json.writeValueAsString(Map.of(field,value))).andExpect(status().isBadRequest());
        assertThat(mutations().equals(before)).isTrue();
    }
    @ParameterizedTest @ValueSource(strings={"get","patch","delete"})
    void nonexistentUserProducesNotFoundWithoutDomainChanges(String method) throws Exception {
        UUID absent=UUID.randomUUID();var before=mutations();String path="/api/v1/users/"+absent;
        var request=switch(method) {case "get"->get(path);case "delete"->delete(path);default->patch(path)
                .header("If-Match","\"1\"").contentType("application/json").content("{\"displayName\":\"Missing user\"}");};
        mvc.perform(request.header("Authorization","Bearer "+bearer)).andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("USER_NOT_FOUND"));
        assertThat(mutations().equals(before)).isTrue();
    }
    @ParameterizedTest @ValueSource(strings={"active-create","deleted-create","active-rename","deleted-rename"})
    void A04_usernamesStayCaseInsensitiveAndReservedAfterDeletion(String scenario) throws Exception {
        var reserved=create("Reserved.User",Role.VIEWER,List.of());var target=create("rename.target",Role.EDITOR,List.of(ROOT));
        if(scenario.startsWith("deleted")) users.delete(admin,reserved.id(),"fixture-delete");
        var before=mutations();
        if(scenario.endsWith("create")) postUser(createBody("RESERVED.USER","VIEWER")).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("USERNAME_ALREADY_EXISTS"));
        else patchUser(target,"{\"username\":\"RESERVED.USER\",\"role\":\"ADMINISTRATOR\"}").andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("USERNAME_ALREADY_EXISTS"));
        assertThat(mutations().equals(before)).isTrue(); // Includes grants/audit removed by a failed promotion.
    }
    @Test void listFiltersAreCombinedBeforePaginationAndCountsAndIncludeDeletedWhenRequested() throws Exception {
        var a=create("filter.alpha",Role.VIEWER,List.of(ROOT));var b=create("filter.beta",Role.VIEWER,List.of());
        var c=create("filter.gamma",Role.EDITOR,List.of());var d=create("filter.delta",Role.VIEWER,List.of());
        users.patch(admin,b.id(),b.version(),Map.of("state","DISABLED"),"fixture-disable");users.delete(admin,d.id(),"fixture-delete");
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param("role","VIEWER").param("state","ACTIVE").param("size","1"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].id").value(a.id().toString()));
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param("username","FILTER.BETA").param("role","VIEWER").param("state","DISABLED"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].id").value(b.id().toString()));
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param("username","filter.beta").param("state","ACTIVE"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(0)).andExpect(jsonPath("$.items").isEmpty());
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param("state","DELETED"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].id").value(d.id().toString()));
        Set<String> seen=new HashSet<>();List<String> names=new ArrayList<>();
        for(int page=0;page<3;page++) {
            var response=mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param("size","2").param("page",Integer.toString(page)))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(5)).andReturn().getResponse();
            for(var item:json.readTree(response.getContentAsString()).get("items")) {publicUser(item);assertThat(seen.add(item.get("id").asText())).isTrue();names.add(item.get("username").asText());}
        }
        assertThat(seen).hasSize(5);assertThat(names).isSorted();
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param("role","EDITOR").param("page","1").param("size","1"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items").isEmpty());
        assertThat(c.role()).isEqualTo(Role.EDITOR);
    }
    @ParameterizedTest @CsvSource({"page,-1","page,1000001","size,0","size,101","role,SUPERUSER","state,LOCKED","username,ab","username,x' OR 1=1--"})
    void invalidListFiltersAndPaginationAreRejected(String parameter,String value) throws Exception {
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+bearer).param(parameter,value)).andExpect(status().isBadRequest());
    }
    @ParameterizedTest @EnumSource(value=Role.class,names={"REVIEWER","EDITOR","VIEWER"})
    void A37_nonAdminsCannotUseAnyUserAdministrationRoute(Role role) throws Exception {
        var target=create("protected.target",Role.VIEWER,List.of(ROOT));create("ordinary.user",role,List.of());String token=ordinary("ordinary.user").accessToken();
        var before=mutations();
        for(var request:List.of(get("/api/v1/users"),get("/api/v1/users/"+target.id()),post("/api/v1/users").content(json.writeValueAsString(createBody("forbidden.new","VIEWER"))),
                patch("/api/v1/users/"+target.id()).header("If-Match","\""+target.version()+"\"").content("{\"role\":\"ADMINISTRATOR\"}"),delete("/api/v1/users/"+target.id()),
                post("/api/v1/users/"+target.id()+"/password-reset").content(json.writeValueAsString(Map.of("temporaryPassword",TEMP))),
                post("/api/v1/users/"+target.id()+"/resources").content("{\"uris\":[\""+ROOT+"\"]}"),
                post("/api/v1/users/"+target.id()+"/resources/removals").content("{\"uris\":[\""+ROOT+"\"]}"))) {
            mvc.perform(request.header("Authorization","Bearer "+token).contentType("application/json"))
                    .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN"));
        }
        assertThat(mutations().equals(before)).isTrue();
    }
    @ParameterizedTest @ValueSource(strings={"initialPassword","password","resourceUris","id","authzVersion","mustChangePassword","state-deleted","role-array","username-null","empty"})
    void patchRejectsProtectedFieldsAndInvalidStatesOrTypes(String scenario) throws Exception {
        var user=create("patch.viewer",Role.VIEWER,List.of(ROOT));var before=mutations();
        String body=switch(scenario) {case "state-deleted"->"{\"state\":\"DELETED\"}";case "role-array"->"{\"role\":[\"VIEWER\",\"EDITOR\"]}";
            case "username-null"->"{\"username\":null}";case "empty"->"{}";default->json.writeValueAsString(Map.of(scenario,"forbidden"));};
        patchUser(user,body).andExpect(status().isBadRequest());assertThat(mutations().equals(before)).isTrue();
    }
    @ParameterizedTest @ValueSource(strings={"missing","1","W/\"1\"","*","\"-1\"","\"999999999999999999999999999999\"","\"1\",\"2\""})
    void invalidVersionHeadersCannotChangeTheProfile(String version) throws Exception {
        var user=create("version.viewer",Role.VIEWER,List.of());var before=mutations();
        var request=patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+bearer).contentType("application/json").content("{\"displayName\":\"changed\"}");
        if(!version.equals("missing")) request.header("If-Match",version);
        mvc.perform(request).andExpect(status().isBadRequest());assertThat(mutations().equals(before)).isTrue();
    }
    @Test void A38_twoConcurrentHttpUpdatesUsingOneVersionCommitOnlyOneProfileAndAudit() throws Exception {
        var user=create("concurrent.viewer",Role.VIEWER,List.of());long events=db.queryForObject("SELECT count(*) FROM audit_events",Long.class);
        try(var executor=Executors.newFixedThreadPool(2)) {
            var barrier=new CyclicBarrier(2);List<Future<Integer>> responses=new ArrayList<>();
            for(String name:List.of("First update","Second update")) responses.add(executor.submit(()-> {
                barrier.await();return mvc.perform(patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+bearer)
                        .header("If-Match","\""+user.version()+"\"").contentType("application/json").content(json.writeValueAsString(Map.of("displayName",name))))
                        .andReturn().getResponse().getStatus();
            }));
            assertThat(List.of(responses.get(0).get(15,TimeUnit.SECONDS),responses.get(1).get(15,TimeUnit.SECONDS))).containsExactlyInAnyOrder(200,409);
        }
        assertThat(users.view(user.id()).version()).isEqualTo(user.version()+1);
        assertThat(users.view(user.id()).displayName()).isIn("First update","Second update");
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events",Long.class)).isEqualTo(events+1);
        patchUser(users.view(user.id()),"{\"displayName\":\"Latest\"}").andExpect(status().isOk());
        mvc.perform(patch("/api/v1/users/"+user.id()).header("Authorization","Bearer "+bearer).header("If-Match","\""+user.version()+"\"")
                .contentType("application/json").content("{\"displayName\":\"Stale\"}")).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("USER_VERSION_CONFLICT"));
    }
    @Test void promotionAndDemotionRemoveAssignmentsAndApplyImmediatelyToTheSameBearer() throws Exception {
        var user=create("promoted.editor",Role.EDITOR,List.of(ROOT));var login=ordinary(user.username());var current=users.view(user.id());
        patchUser(current,"{\"role\":\"ADMINISTRATOR\"}").andExpect(status().isOk()).andExpect(jsonPath("$.globalAccess").value(true)).andExpect(jsonPath("$.resourceUris").isEmpty());
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isOk());
        assertThat(users.view(user.id()).authzVersion()).isEqualTo(current.authzVersion()+1);
        patchUser(users.view(user.id()),"{\"role\":\"VIEWER\"}").andExpect(status().isOk()).andExpect(jsonPath("$.globalAccess").value(false)).andExpect(jsonPath("$.resourceUris").isEmpty());
        mvc.perform(get("/api/v1/users").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/users/"+admin.user().id()).header("Authorization","Bearer "+login.accessToken())).andExpect(status().isForbidden());
        assertThat(users.view(user.id()).authzVersion()).isEqualTo(current.authzVersion()+2);
        assertThat(db.queryForObject("SELECT count(*) FROM audit_events WHERE event_type='RESOURCE_REVOKED' AND details->>'targetUserId'=?",Integer.class,user.id().toString())).isEqualTo(1);
    }
    @Test void selfDeleteAndLastAdminChangesAreRejectedByHttpWithoutMutations() throws Exception {
        var before=mutations();mvc.perform(delete("/api/v1/users/"+admin.user().id()).header("Authorization","Bearer "+bearer))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN"));
        for(String body:List.of("{\"role\":\"VIEWER\"}","{\"state\":\"DISABLED\"}"))
            patchUser(users.view(admin.user().id()),body).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("LAST_ACTIVE_ADMIN"));
        assertThat(mutations().equals(before)).isTrue();
    }
    @Test void creationWithUnregisteredOrInactiveRootsAndAdministratorAssignmentsRollsBack() throws Exception {
        catalog.upsert(List.of(new CatalogService.Root("urn:lexo:inactive",CatalogService.Kind.DICTIONARY,"Inactive")),"admin-test");
        catalog.deactivate(List.of("urn:lexo:inactive"),"admin-test");
        for(String bad:List.of("urn:lexo:missing","urn:lexo:inactive")) {
            var before=mutations();var body=createBody("invalid.roots","EDITOR");body.put("resourceUris",List.of(ROOT,bad));
            postUser(body).andExpect(status().isNotFound());assertThat(mutations().equals(before)).isTrue();
        }
        var body=createBody("invalid.admin","ADMINISTRATOR");body.put("resourceUris",List.of(ROOT));var before=mutations();
        postUser(body).andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("INVALID_RESOURCE_SET"));assertThat(mutations().equals(before)).isTrue();
    }
}
