package it.cnr.ilc.lexoauth.audit;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.security.Secrets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.*;

@Service
public class AuditIngestion {
    public enum EventType { CREATE, UPDATE, DELETE, LOCK, UNLOCK, STATUS_CHANGE }
    public enum Result { COMMITTED, FAILED, PARTIAL }
    public record Event(UUID eventId,Instant occurredAt,UUID actorUserId,String actorUsername,UUID sessionId,
                        EventType eventType,Result result,String source,String resourceUri,List<String> ownerUris,
                        UUID operationId,String requestId,JsonNode changes,JsonNode details) {}
    public record Batch(List<Event> events) {}
    public record Receipt(int accepted,int duplicates,int rejected,String requestId) {}
    private record Prepared(Event event,String hash,AuditSanitizer.Content content) {}
    private final JdbcTemplate db;
    private final NamedParameterJdbcTemplate named;
    private final ObjectMapper json;
    private final CanonicalJson canonical;
    private final AuditSanitizer sanitizer;
    private final io.micrometer.core.instrument.Counter ingested;
    private final io.micrometer.core.instrument.Counter duplicate;
    public AuditIngestion(JdbcTemplate db,NamedParameterJdbcTemplate named,ObjectMapper json,CanonicalJson canonical,AuditSanitizer sanitizer,io.micrometer.core.instrument.MeterRegistry metrics) {
        this.db=db;this.named=named;this.json=json;this.canonical=canonical;this.sanitizer=sanitizer;
        ingested=metrics.counter("audit_events_ingested");duplicate=metrics.counter("audit_events_duplicate");
    }
    private Prepared prepare(Event e) {
        if(e==null || e.eventId()==null || e.occurredAt()==null || e.occurredAt().isAfter(Instant.now().plusSeconds(300))
                || e.actorUserId()==null || e.sessionId()==null || e.operationId()==null || e.eventType()==null || e.result()==null
                || !"LEXO_SERVER".equals(e.source()) || e.requestId()==null || !e.requestId().matches("[A-Za-z0-9._-]{1,128}"))
            throw new ApiException(422,"INVALID_AUDIT_EVENT");
        try {
            Validation.username(e.actorUsername());Validation.iri(e.resourceUri());Validation.uris(e.ownerUris(),1,100);
            if(e.changes()!=null && !e.changes().isNull()) {
                if(!e.changes().isObject()) throw new IllegalArgumentException();
                Set<String> allowed=Set.of("summary","predicates","before","after");
                if(e.changes().properties().stream().anyMatch(p->!allowed.contains(p.getKey()))) throw new IllegalArgumentException();
                var summary=e.changes().get("summary");if(summary!=null && !summary.isTextual()) throw new IllegalArgumentException();
                var predicates=e.changes().get("predicates");
                if(predicates!=null) {if(!predicates.isArray())throw new IllegalArgumentException();for(var p:predicates){if(!p.isTextual())throw new IllegalArgumentException();Validation.iri(p.asText());}}
                var before=e.changes().get("before");var after=e.changes().get("after");
                boolean fields=(before!=null && before.isObject() && !before.isEmpty()) || (after!=null && after.isObject() && !after.isEmpty());
                if(!fields && (predicates==null || predicates.isEmpty())) throw new IllegalArgumentException();
            } else throw new IllegalArgumentException();
            if(e.details()!=null && !e.details().isNull() && !e.details().isObject()) throw new IllegalArgumentException();
            if(e.eventType()==EventType.LOCK || e.eventType()==EventType.UNLOCK) {
                String before=e.eventType()==EventType.LOCK?"completed":"revised",after=e.eventType()==EventType.LOCK?"revised":"completed";
                if(e.changes()==null || !before.equals(e.changes().path("before").path("status").asText())
                        || !after.equals(e.changes().path("after").path("status").asText())) throw new IllegalArgumentException();
            }
            if(e.eventType()==EventType.STATUS_CHANGE) {
                String before=e.changes().path("before").path("status").asText(),after=e.changes().path("after").path("status").asText();
                if(!(("working".equals(before) && "completed".equals(after)) || ("completed".equals(before) && "working".equals(after)))) throw new IllegalArgumentException();
            }
        } catch(Exception ex) { throw new ApiException(422,"INVALID_AUDIT_EVENT"); }
        var normalized=new Event(e.eventId(),e.occurredAt(),e.actorUserId(),e.actorUsername(),e.sessionId(),e.eventType(),e.result(),
                e.source(),e.resourceUri(),e.ownerUris().stream().sorted().toList(),e.operationId(),e.requestId(),e.changes(),e.details());
        String raw=canonical.write(normalized);
        return new Prepared(e,HexFormat.of().formatHex(Secrets.hash(raw)),sanitizer.sanitize(e.changes(),e.details()));
    }
    @Transactional public Receipt ingest(Batch batch,String requestId) {
        if(batch==null || batch.events()==null || batch.events().isEmpty() || batch.events().size()>100) throw new ApiException(422,"INVALID_AUDIT_BATCH");
        List<Prepared> events=batch.events().stream().map(this::prepare).sorted(Comparator.comparing(p->p.event().eventId())).toList();
        Set<UUID> actors=new HashSet<>();events.forEach(p->actors.add(p.event().actorUserId()));
        int known=named.queryForObject("SELECT count(*) FROM users WHERE id IN (:actors)",Map.of("actors",actors),Integer.class);
        if(known!=actors.size()) throw new ApiException(422,"INVALID_AUDIT_EVENT");
        int accepted=0,duplicates=0;
        for(var p:events) {
            var e=p.event();var content=p.content();
            int inserted=db.update("INSERT INTO audit_events(event_id,payload_hash,occurred_at,actor_user_id,actor_username,session_id,event_type,result,source,resource_uri,owner_uris,request_id,operation_id,changes,details) "
                    + "VALUES(?,?,?,?,?,?,?,?,?,?,?::jsonb,?,?,?::jsonb,?::jsonb) ON CONFLICT(event_id) DO NOTHING",e.eventId(),p.hash(),Timestamp.from(e.occurredAt()),
                    e.actorUserId(),e.actorUsername(),e.sessionId(),e.eventType().name(),e.result().name(),e.source(),e.resourceUri(),json.writeValueAsString(e.ownerUris()),
                    e.requestId(),e.operationId(),content.changes()==null?null:json.writeValueAsString(content.changes()),content.details()==null?null:json.writeValueAsString(content.details()));
            if(inserted==0) {
                String hash=db.queryForObject("SELECT payload_hash FROM audit_events WHERE event_id=?",String.class,e.eventId());
                if(!p.hash().equals(hash)) throw new ApiException(409,"AUDIT_EVENT_CONFLICT");
                duplicates++;
            } else accepted++;
        }
        int committed=accepted,repeated=duplicates;
        org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(new org.springframework.transaction.support.TransactionSynchronization() {
            @Override public void afterCommit() {ingested.increment(committed);duplicate.increment(repeated);}
        });
        return new Receipt(accepted,duplicates,0,requestId);
    }
}
