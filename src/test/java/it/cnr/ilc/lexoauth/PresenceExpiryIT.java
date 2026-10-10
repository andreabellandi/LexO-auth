package it.cnr.ilc.lexoauth;

import it.cnr.ilc.lexoauth.auth.AuthService;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import it.cnr.ilc.lexoauth.user.BootstrapAdmin;
import java.sql.Timestamp;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.*;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc(print=org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint.NONE)
@ActiveProfiles("test")
class PresenceExpiryIT {
    @DynamicPropertySource static void configuration(DynamicPropertyRegistry r) {
        AuthTestEnvironment.configure(r);r.add("lexo.presence.idle-after-seconds",()->30);
    }
    @Autowired BootstrapAdmin bootstrap;
    @Autowired AuthService auth;
    @Autowired LiveIdentity identity;
    @Autowired JdbcTemplate db;
    @Autowired MockMvc mvc;
    @Test void actualIdleThresholdKeepsIconAndHeartbeatDoesNotResetActivity() throws Exception {
        db.execute("TRUNCATE request_limits,users,resource_catalog,user_resources,sessions,refresh_tokens,access_tokens,password_change_challenges,login_attempts,resource_sync_runs,resource_sync_items,audit_events,security_events CASCADE");
        db.update("INSERT INTO installation_state(id) VALUES(true)");
        String temporary="Temporary presence expiry fixture 🔒",password="Changed presence expiry fixture 🔐";
        assertThat(bootstrap.create("presence.admin",temporary)).isTrue();
        var setup=auth.login("presence.admin",temporary,"127.0.0.1","test");
        auth.changePassword(identity.authenticate(setup.passwordChangeToken(),true),null,password,"test");
        var login=auth.login("presence.admin",password,"127.0.0.1","test");
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.users[0].status").value("ACTIVE"));
        Instant activity=db.queryForObject("SELECT last_activity_at FROM sessions WHERE id=?",Timestamp.class,login.sessionId()).toInstant();
        while(Instant.now().isBefore(activity.plusSeconds(31))) Thread.sleep(100);
        mvc.perform(post("/api/v1/presence/heartbeat").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(1)).andExpect(jsonPath("$.users[0].status").value("IDLE"));
        assertThat(db.queryForObject("SELECT last_activity_at FROM sessions WHERE id=?",Timestamp.class,login.sessionId()).toInstant()).isEqualTo(activity);
        mvc.perform(post("/api/v1/presence/activity").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+login.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.users[0].status").value("ACTIVE"));
        mvc.perform(post("/api/v1/auth/logout").header("Authorization","Bearer "+login.accessToken())).andExpect(status().isNoContent());
        // A new login creates a fresh session; the revoked session must not add a duplicate icon.
        var observer=auth.login("presence.admin",password,"127.0.0.2","test");
        assertThat(db.queryForObject("SELECT revoked_at IS NOT NULL FROM sessions WHERE id=?",Boolean.class,login.sessionId())).isTrue();
        mvc.perform(get("/api/v1/presence/online").header("Authorization","Bearer "+observer.accessToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.count").value(1));
    }
}
