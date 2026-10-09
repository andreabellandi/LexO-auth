package it.cnr.ilc.lexoauth.audit;

import it.cnr.ilc.lexoauth.session.LiveIdentity;
import java.time.Instant;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
public class HistoryController {
    private final HistoryService history;
    public HistoryController(HistoryService history) { this.history=history; }
    @GetMapping("/users/{id}/history") public HistoryService.Page user(@RequestAttribute("principal") LiveIdentity.Principal p,@PathVariable UUID id,
            @RequestParam(required=false) Instant from,@RequestParam(required=false) Instant to,@RequestParam(required=false) String eventType,
            @RequestParam(required=false) String resourceUri,@RequestParam(required=false) String cursor,@RequestParam(defaultValue="50") int limit) {
        return history.read(p,id,false,new HistoryService.Filters(from,to,eventType,resourceUri),cursor,limit);
    }
    @GetMapping("/me/history") public HistoryService.Page me(@RequestAttribute("principal") LiveIdentity.Principal p,
            @RequestParam(required=false) Instant from,@RequestParam(required=false) Instant to,@RequestParam(required=false) String eventType,
            @RequestParam(required=false) String resourceUri,@RequestParam(required=false) String cursor,@RequestParam(defaultValue="50") int limit) {
        return history.read(p,p.user().id(),false,new HistoryService.Filters(from,to,eventType,resourceUri),cursor,limit);
    }
    @GetMapping("/audit/events") public HistoryService.Page global(@RequestAttribute("principal") LiveIdentity.Principal p,@RequestParam(required=false) UUID userId,
            @RequestParam(required=false) Instant from,@RequestParam(required=false) Instant to,@RequestParam(required=false) String eventType,
            @RequestParam(required=false) String resourceUri,@RequestParam(required=false) String cursor,@RequestParam(defaultValue="50") int limit) {
        return history.read(p,userId,true,new HistoryService.Filters(from,to,eventType,resourceUri),cursor,limit);
    }
}
