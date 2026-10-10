package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthService;
import it.cnr.ilc.lexoauth.session.TokenCodec;
import it.cnr.ilc.lexoauth.user.BootstrapAdmin;
import jakarta.servlet.http.Cookie;
import java.nio.file.Files;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Actual clock and ledger expiry, isolated context using the minimum supported access TTL. */
@SpringBootTest
@AutoConfigureMockMvc(print=org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint.NONE)
@org.springframework.test.context.ActiveProfiles("test")
class TokenExpiryIT {
    @DynamicPropertySource static void configuration(DynamicPropertyRegistry r) {
        AuthTestEnvironment.configure(r);r.add("lexo.access-ttl-seconds",()->60);
    }
    @Autowired BootstrapAdmin bootstrap;
    @Autowired AuthService auth;
    @Autowired TokenCodec tokens;
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired org.springframework.jdbc.core.JdbcTemplate db;
    @Test void A17_actualAccessExpiryDeniesMeAndIntrospectionButRefreshIssuesNewJti() throws Exception {
        db.execute("TRUNCATE request_limits,users,resource_catalog,user_resources,sessions,refresh_tokens,access_tokens,password_change_challenges,login_attempts,resource_sync_runs,resource_sync_items,audit_events,security_events CASCADE");
        db.update("INSERT INTO installation_state(id) VALUES(true)");
        String temporary="Temporary expiry fixture passphrase 🔒",password="Changed expiry fixture passphrase 🔐";
        assertThat(bootstrap.create("expiry.admin",temporary)).isTrue();
        var response=mvc.perform(get("/api/v1/auth/csrf")).andExpect(status().isOk()).andReturn().getResponse();
        String csrf=json.readTree(response.getContentAsString()).get("csrfToken").asText();
        var setup=mvc.perform(post("/api/v1/auth/login").header("Origin","http://localhost:3000")
                .header("X-CSRF-Token",csrf).cookie(new Cookie("XSRF-TOKEN",csrf)).contentType("application/json")
                .content(json.writeValueAsString(java.util.Map.of("username","expiry.admin","password",temporary))))
                .andExpect(status().isOk()).andReturn().getResponse();
        String challenge=json.readTree(setup.getContentAsString()).get("passwordChangeToken").asText();
        mvc.perform(post("/api/v1/auth/change-password").header("Authorization","Bearer "+challenge)
                .contentType("application/json").content(json.writeValueAsString(java.util.Map.of("newPassword",password))))
                .andExpect(status().isNoContent());
        var login=auth.login("expiry.admin",password,"127.0.0.1","expiry-test");
        var original=tokens.verify(login.accessToken(),false);
        assertThat(login.expiresIn()).isEqualTo(60);
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isOk());
        String service=Files.readString(TestKeys.SERVICE);
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+login.accessToken())
                .header("X-LexO-Service-Key",service)).andExpect(status().isOk());
        // No forged claims, DB timestamp manipulation or mocked clock: let the issued JWT expire.
        while(Instant.now().isBefore(original.expiresAt().plusSeconds(1))) Thread.sleep(100);
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+login.accessToken())
                .header("X-LexO-Service-Key",service)).andExpect(status().isUnauthorized());
        response=mvc.perform(get("/api/v1/auth/csrf").cookie(new Cookie("lexo_refresh",login.refresh())))
                .andExpect(status().isOk()).andReturn().getResponse();
        csrf=json.readTree(response.getContentAsString()).get("csrfToken").asText();
        response=mvc.perform(post("/api/v1/auth/refresh").header("Origin","http://localhost:3000").header("X-CSRF-Token",csrf)
                .cookie(new Cookie("lexo_refresh",login.refresh()),new Cookie("XSRF-TOKEN",csrf)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.expiresIn").value(60)).andReturn().getResponse();
        String fresh=json.readTree(response.getContentAsString()).get("accessToken").asText();
        var renewed=tokens.verify(fresh,false);
        assertThat(renewed.jti()).isNotEqualTo(original.jti());assertThat(renewed.sid()).isEqualTo(original.sid());
        assertThat(login.refresh().equals(response.getCookie("lexo_refresh").getValue())).isFalse();
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+fresh)).andExpect(status().isOk());
        mvc.perform(post("/api/v1/internal/tokens/introspect").header("Authorization","Bearer "+fresh)
                .header("X-LexO-Service-Key",service)).andExpect(status().isOk());
        mvc.perform(get("/api/v1/auth/me").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isUnauthorized());
    }
}
