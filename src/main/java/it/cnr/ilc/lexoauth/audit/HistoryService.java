package it.cnr.ilc.lexoauth.audit;

import it.cnr.ilc.lexoauth.common.*;
import it.cnr.ilc.lexoauth.session.LiveIdentity;
import it.cnr.ilc.lexoauth.user.*;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.*;
import tools.jackson.databind.ObjectMapper;

@Service
public class HistoryService {
    public record Filters(Instant from,Instant to,String eventType,String resourceUri) {}
    public record Page(List<Map<String,Object>> items,String nextCursor) {}
    private final NamedParameterJdbcTemplate db;
    private final LiveIdentity identity;
    private final UserRepository users;
    private final ObjectMapper json;
    private final CursorCodec cursors;
    public HistoryService(NamedParameterJdbcTemplate db,LiveIdentity identity,UserRepository users,ObjectMapper json,CursorCodec cursors) {
        this.db=db;this.identity=identity;this.users=users;this.json=json;this.cursors=cursors;
    }
    @Transactional(readOnly=true,isolation=Isolation.REPEATABLE_READ)
    public Page read(LiveIdentity.Principal original,UUID actorId,boolean global,Filters filters,String cursor,int limit) {
        var p=identity.current(original.claims()); boolean admin=p.user().role()==Role.ADMINISTRATOR;
        if(global) LiveIdentity.admin(p);
        else if(actorId==null || (!actorId.equals(p.user().id()) && !admin)) throw new ApiException(403,"FORBIDDEN");
        if(actorId!=null) users.get(actorId,false);
        if(limit<1 || limit>100 || (filters.from()!=null && filters.to()!=null && filters.from().isAfter(filters.to()))) throw new ApiException(400,"INVALID_REQUEST");
        if(filters.eventType()!=null && !filters.eventType().matches("[A-Z_]{1,40}")) throw new ApiException(400,"INVALID_REQUEST");
        if(filters.resourceUri()!=null) Validation.iri(filters.resourceUri());
        String scope="history:"+p.user().id()+":"+global+":"+actorId+":"+filters.from()+":"+filters.to()+":"+filters.eventType()+":"+filters.resourceUri();
        var position=cursors.read(cursor,scope);var args=new HashMap<String,Object>();
        args.put("viewer",p.user().id());args.put("admin",admin);args.put("asOf",Timestamp.from(position.asOf()));args.put("limit",limit+1);
        StringBuilder where=new StringBuilder(" WHERE e.received_at<=:asOf");
        if(actorId!=null) {where.append(" AND e.actor_user_id=:actor");args.put("actor",actorId);}
        if(filters.from()!=null) {where.append(" AND e.occurred_at>=:from");args.put("from",Timestamp.from(filters.from()));}
        if(filters.to()!=null) {where.append(" AND e.occurred_at<=:to");args.put("to",Timestamp.from(filters.to()));}
        if(filters.eventType()!=null) {where.append(" AND e.event_type=:type");args.put("type",filters.eventType());}
        if(filters.resourceUri()!=null) {where.append(" AND e.resource_uri=:resource");args.put("resource",filters.resourceUri());}
        if(position.time()!=null) {where.append(" AND (e.occurred_at,e.event_id)<(:time,:id)");args.put("time",Timestamp.from(position.time()));args.put("id",position.id());}
        String visibility="(:admin OR (jsonb_array_length(e.owner_uris)>0 AND NOT EXISTS("+
                "SELECT 1 FROM jsonb_array_elements_text(e.owner_uris) o(uri) WHERE NOT EXISTS("+
                "SELECT 1 FROM resource_catalog c JOIN user_resources g ON g.resource_uri=c.uri " +
                "WHERE c.uri=o.uri AND c.active AND g.user_id=:viewer)))) AS details_visible";
        var rows=db.query("SELECT e.*,"+visibility+" FROM audit_events e"+where+" ORDER BY e.occurred_at DESC,e.event_id DESC LIMIT :limit",args,(rs,n)->{
            var event=new LinkedHashMap<String,Object>();
            event.put("eventId",rs.getObject("event_id",UUID.class));event.put("occurredAt",rs.getTimestamp("occurred_at").toInstant());
            event.put("receivedAt",rs.getTimestamp("received_at").toInstant());event.put("actorUserId",rs.getObject("actor_user_id",UUID.class));
            event.put("actorUsername",rs.getString("actor_username"));event.put("sessionId",rs.getObject("session_id",UUID.class));
            event.put("eventType",rs.getString("event_type"));event.put("result",rs.getString("result"));event.put("source",rs.getString("source"));
            event.put("resourceUri",rs.getString("resource_uri"));event.put("ownerUris",json.readTree(rs.getString("owner_uris")));
            event.put("requestId",rs.getString("request_id"));event.put("operationId",rs.getObject("operation_id",UUID.class));
            boolean visible=rs.getBoolean("details_visible");event.put("detailsRedacted",!visible);
            if(visible) {
                if(rs.getString("changes")!=null) event.put("changes",json.readTree(rs.getString("changes")));
                if(rs.getString("details")!=null) event.put("details",json.readTree(rs.getString("details")));
            }
            return (Map<String,Object>)event;
        });
        boolean more=rows.size()>limit;var selected=rows.subList(0,Math.min(rows.size(),limit));
        String next=more?cursors.next((Instant)selected.getLast().get("occurredAt"),(UUID)selected.getLast().get("eventId"),position):null;
        return new Page(List.copyOf(selected),next);
    }
}
