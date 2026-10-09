package it.cnr.ilc.lexoauth.audit;

import java.util.*;
import java.time.Instant;
import java.security.MessageDigest;
import it.cnr.ilc.lexoauth.user.User;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

/** Called inside the transaction of the mutation. No credentials or request bodies. */
@Component
public class LocalAudit {
    private final JdbcTemplate db;
    private final ObjectMapper json;
    public LocalAudit(JdbcTemplate db,ObjectMapper json) { this.db=db; this.json=json; }
    public void record(User actor,UUID sid,String type,UUID target,String requestId,Map<String,?> details) {
        UUID event=UUID.randomUUID(); Instant now=Instant.now();
        var safeDetails=new TreeMap<String,Object>(details); if(target!=null) safeDetails.put("targetUserId",target.toString());
        String payload=json.writeValueAsString(safeDetails);
        String hash;
        try { hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
        catch(java.security.NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
        db.update("INSERT INTO audit_events(event_id,payload_hash,occurred_at,actor_user_id,actor_username,session_id,event_type,result,source,request_id,details) "
                        + "VALUES (?,?,?,?,?,?,?,'COMMITTED','LEXO_AUTH',?,?::jsonb)",event,hash,java.sql.Timestamp.from(now),
                actor==null?null:actor.id(),actor==null?null:actor.username(),sid,type,requestId,payload);
    }
    public void security(UUID actor,String type,String principal,String ip,String requestId,String reason) {
        db.update("INSERT INTO security_events(id,type,actor_user_id,principal_key,ip_key,request_id,result,reason_code) VALUES(?,?,?,?,?,?,'DENIED',?)",
                UUID.randomUUID(),type,actor,principal,ip,requestId,reason);
    }
}
