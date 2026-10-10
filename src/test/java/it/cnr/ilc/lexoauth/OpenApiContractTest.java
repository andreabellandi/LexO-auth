package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthController;
import it.cnr.ilc.lexoauth.user.UserController;
import it.cnr.ilc.lexoauth.resource.ResourceController;
import it.cnr.ilc.lexoauth.presence.PresenceController;
import it.cnr.ilc.lexoauth.internal.InternalController;
import it.cnr.ilc.lexoauth.session.JwksController;
import it.cnr.ilc.lexoauth.session.SessionController;
import it.cnr.ilc.lexoauth.audit.HistoryController;
import java.nio.file.*;
import java.lang.reflect.Method;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.*;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;

class OpenApiContractTest {
    @Test void administrativeUserFiltersAndPaginationAreDocumentedWithBoundedTypedParameters() throws Exception {
        var spec=new ObjectMapper().readTree(Files.readString(Path.of("docs/openapi.json")));
        var route=spec.get("paths").get("/api/v1/users").get("get");
        Set<String> filters=new HashSet<>();route.get("parameters").forEach(p->filters.add(p.get("name").asText()));
        assertThat(filters).containsExactlyInAnyOrder("page","size","username","role","state");
        assertThat(route.get("responses").get("200").get("content").get("application/json").get("schema").get("$ref").asText())
                .isEqualTo("#/components/schemas/UserPage");
        assertThat(spec.get("components").get("schemas").get("UserPage").get("properties").get("size").get("maximum").asInt()).isEqualTo(100);
    }
    @Test void globalPresenceContractDocumentsActivityAndIconStatusWithoutPrivateFields() throws Exception {
        var spec=new ObjectMapper().readTree(Files.readString(Path.of("docs/openapi.json")));
        var person=spec.get("components").get("schemas").get("PresencePerson");
        Set<String> fields=new HashSet<>();person.get("properties").properties().forEach(entry->fields.add(entry.getKey()));
        assertThat(fields).containsExactlyInAnyOrder("userId","username","displayName","status");
        assertThat(person.get("properties").get("status").get("enum").toString()).isEqualTo("[\"ACTIVE\",\"IDLE\"]");
        assertThat(spec.get("paths").get("/api/v1/presence/activity").get("post").has("requestBody")).isFalse();
        assertThat(spec.get("paths").get("/api/v1/presence/online").get("get").get("responses").get("200")
                .get("content").get("application/json").get("schema").get("$ref").asText()).isEqualTo("#/components/schemas/PresenceSnapshot");
    }
    @Test void allImplementedEndpointsAreDocumentedAndNoPendingEndpointAdvertised() throws Exception {
        var spec=new ObjectMapper().readTree(Files.readString(Path.of("docs/openapi.json")));
        assertThat(spec.get("openapi").asText()).isEqualTo("3.1.0"); Set<String> implemented=new HashSet<>();
        for(Class<?> type:List.of(AuthController.class,UserController.class,ResourceController.class,
                it.cnr.ilc.lexoauth.installation.InstallationController.class,PresenceController.class,InternalController.class,JwksController.class,SessionController.class,HistoryController.class)) {
            RequestMapping base=type.getAnnotation(RequestMapping.class); String prefix=base==null?"":base.value()[0];
            for(Method method:type.getDeclaredMethods()) {
                String verb=null,path=null;
                if(method.isAnnotationPresent(GetMapping.class)){verb="get"; var v=method.getAnnotation(GetMapping.class).value();path=v.length==0?"":v[0];}
                if(method.isAnnotationPresent(PostMapping.class)){verb="post";var v=method.getAnnotation(PostMapping.class).value();path=v.length==0?"":v[0];}
                if(method.isAnnotationPresent(PatchMapping.class)){verb="patch";var v=method.getAnnotation(PatchMapping.class).value();path=v.length==0?"":v[0];}
                if(method.isAnnotationPresent(DeleteMapping.class)){verb="delete";var v=method.getAnnotation(DeleteMapping.class).value();path=v.length==0?"":v[0];}
                if(verb!=null) {
                    assertThat(spec.get("paths").has(prefix+path)).as(prefix+path).isTrue();
                    assertThat(spec.get("paths").get(prefix+path).has(verb)).isTrue();
                    implemented.add(verb+" "+prefix+path);
                }
            }
        }
        Set<String> documented=new HashSet<>();
        spec.get("paths").properties().forEach(path->path.getValue().properties().forEach(verb->documented.add(verb.getKey()+" "+path.getKey())));
        assertThat(documented).isEqualTo(implemented);
    }
}
