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
    private final CanonicalJson canonical;
    private final AuditSanitizer sanitizer;
    public LocalAudit(JdbcTemplate db,ObjectMapper json,CanonicalJson canonical,AuditSanitizer sanitizer) {
        this.db=db; this.json=json;this.canonical=canonical;this.sanitizer=sanitizer;
    }
    public void record(User actor,UUID sid,String type,UUID target,String requestId,Map<String,?> details) {
        record(actor,sid,type,target,requestId,details,null);
    }
    public void record(User actor,UUID sid,String type,UUID target,String requestId,Map<String,?> details,Map<String,?> changes) {
        UUID event=UUID.randomUUID(); Instant now=Instant.now();
        var safeDetails=new TreeMap<String,Object>(details); if(target!=null) safeDetails.put("targetUserId",target.toString());
        var content=sanitizer.sanitize(changes==null?null:json.readTree(json.writeValueAsBytes(changes)),json.readTree(json.writeValueAsBytes(safeDetails)));
        String resource=details.get("resourceUri") instanceof String uri?uri:null;
        List<String> owners=resource==null?List.of():List.of(resource);
        String payload=json.writeValueAsString(content.details());
        var envelope=new TreeMap<String,Object>();envelope.put("eventId",event.toString());envelope.put("occurredAt",now.toString());
        envelope.put("actorUserId",actor==null?null:actor.id().toString());envelope.put("actorUsername",actor==null?null:actor.username());
        envelope.put("sessionId",sid==null?null:sid.toString());envelope.put("eventType",type);envelope.put("result","COMMITTED");
        envelope.put("source","LEXO_AUTH");envelope.put("requestId",requestId);envelope.put("details",content.details());
        envelope.put("resourceUri",resource);envelope.put("ownerUris",owners);
        envelope.put("changes",content.changes());
        String hash;
        try { hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonical.write(envelope).getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
        catch(java.security.NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
        db.update("INSERT INTO audit_events(event_id,payload_hash,occurred_at,actor_user_id,actor_username,session_id,event_type,result,source,resource_uri,owner_uris,request_id,details,changes) "
                        + "VALUES (?,?,?,?,?,?,?,'COMMITTED','LEXO_AUTH',?,?::jsonb,?,?::jsonb,?::jsonb)",event,hash,java.sql.Timestamp.from(now),
                actor==null?null:actor.id(),actor==null?null:actor.username(),sid,type,resource,json.writeValueAsString(owners),requestId,payload,json.writeValueAsString(content.changes()));
    }
    public void security(UUID actor,String type,String principal,String ip,String requestId,String reason) {
        securityOutcome(actor,type,principal,ip,requestId,reason,"DENIED");
    }
    public void securityOutcome(UUID actor,String type,String principal,String ip,String requestId,String reason,String result) {
        db.update("INSERT INTO security_events(id,type,actor_user_id,principal_key,ip_key,request_id,result,reason_code) VALUES(?,?,?,?,?,?,?,?)",
                UUID.randomUUID(),type,actor,principal,ip,requestId,result,reason);
    }
}
